"""Distributed job queue on the application database.

Any number of worker processes, on any number of hosts that share the database, take jobs from the same queue:

* ``enqueue`` stores the job and its lease in one transaction, so an accepted job survives restarts;
* ``claim`` is an atomic conditional UPDATE: of several workers racing for a job exactly one gets it
  (PostgreSQL workers also skip rows another worker has locked);
* a running job's lease is renewed by a heartbeat. If its worker dies, the lease expires and another
  worker takes the job over, up to ``JOB_MAX_ATTEMPTS`` attempts;
* only the worker that holds the lease may record the outcome, so a worker that lost its job to another
  one cannot overwrite the result.

Delivery is therefore *at least once*: handlers must be safe to repeat.
"""
from __future__ import annotations

import gzip
import json
import logging
import os
import socket
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import SessionLocal
from app.core.redis_client import kv_store
from app.models import AnalysisJob, JobLease

logger = logging.getLogger("causaltrace.jobs")



@dataclass
class JobInput:
    job_id: int
    params: dict[str, Any]
    payload: bytes | None = None

    def progress(self, phase: str, done: int, total: int) -> None:
        set_progress(self.job_id, phase, done, total)


Handler = Callable[[Session, JobInput], dict[str, Any]]
FailureHook = Callable[[Session, dict[str, Any]], None]
HANDLERS: dict[str, Handler] = {}
FAILURE_HOOKS: dict[str, FailureHook] = {}


def handler(job_type: str, on_failure: FailureHook | None = None) -> Callable[[Handler], Handler]:
    """Register the handler of a job type. ``on_failure`` runs in the transaction that marks the job failed."""
    def register(fn: Handler) -> Handler:
        HANDLERS[job_type] = fn
        if on_failure:
            FAILURE_HOOKS[job_type] = on_failure
        return fn
    return register


# Progress lives in the key-value store, because a job's transaction can hold SQLite's write lock until it
# ends. Separate workers need Redis for the API to see it; without Redis only the progress bar is missing.
def set_progress(job_id: int, phase: str, done: int, total: int) -> None:
    try:
        kv_store().set(f"job-progress:{job_id}", json.dumps({"phase": phase, "done": done, "total": total}), 3600)
    except Exception:  # progress is informative only and must never fail the job
        logger.debug("could not publish the progress of job %d", job_id, exc_info=True)


def get_progress(job_id: int) -> dict[str, Any] | None:
    value = kv_store().get(f"job-progress:{job_id}")
    return json.loads(value) if value else None


def enqueue(db: Session, job_type: str, params: dict[str, Any], user_id: int | None = None,
            payload: bytes | None = None) -> AnalysisJob:
    if job_type not in HANDLERS:
        raise ValueError(f"unknown job type {job_type}")
    job = AnalysisJob(job_type=job_type, params=params, created_by=user_id)
    db.add(job)
    db.flush()
    db.add(JobLease(job_id=job.id, payload=gzip.compress(payload, 3) if payload is not None else None))
    db.commit()
    return job


def claim(db: Session, worker_id: str) -> tuple[int, int] | None:
    """Take the oldest available job. Returns (job id, attempt), or None when nothing is waiting."""
    s = get_settings()
    while True:
        now = datetime.now(UTC)
        stmt = select(JobLease).where(JobLease.available_at <= now).order_by(JobLease.job_id).limit(1)
        lease = db.scalar(stmt.with_for_update(skip_locked=True))  # the lock clause is ignored by SQLite
        if lease is None:
            db.rollback()
            return None
        job_id, attempts = lease.job_id, lease.attempts
        if attempts >= s.job_max_attempts:
            db.delete(lease)
            _record(db, job_id, status="failed",
                    error=f"gave up after {attempts} attempts: the worker stopped each time")
            db.commit()
            continue
        won = db.execute(update(JobLease).where(JobLease.job_id == job_id, JobLease.attempts == attempts,
                                                JobLease.available_at <= now)
                         .values(attempts=attempts + 1, worker_id=worker_id,
                                 available_at=now + timedelta(seconds=s.job_lease_seconds))
                         .execution_options(synchronize_session=False)).rowcount
        if won != 1:
            db.rollback()
            db.expire_all()
            continue
        db.execute(update(AnalysisJob).where(AnalysisJob.id == job_id).values(status="running", started_at=now))
        db.commit()
        db.expire_all()
        return job_id, attempts + 1


def _record(db: Session, job_id: int, **values: Any) -> None:
    db.execute(update(AnalysisJob).where(AnalysisJob.id == job_id).values(finished_at=datetime.now(UTC), **values))
    if values["status"] == "failed":
        job_type, params = db.execute(select(AnalysisJob.job_type, AnalysisJob.params)
                                      .where(AnalysisJob.id == job_id)).one()
        if job_type in FAILURE_HOOKS:
            FAILURE_HOOKS[job_type](db, dict(params or {}))


def _owned(job_id: int, worker_id: str, attempt: int):
    return (JobLease.job_id == job_id, JobLease.worker_id == worker_id, JobLease.attempts == attempt)


def _heartbeat(job_id: int, worker_id: str, attempt: int, stop: threading.Event) -> None:
    lease = get_settings().job_lease_seconds
    while not stop.wait(lease / 3):
        try:
            with SessionLocal() as db:
                kept = db.execute(update(JobLease).where(*_owned(job_id, worker_id, attempt)).values(
                    available_at=datetime.now(UTC) + timedelta(seconds=lease))).rowcount
                db.commit()
            if not kept:
                return
        except Exception:  # a database hiccup must not end the heartbeat; the next beat retries
            logger.warning("heartbeat of job %d failed", job_id, exc_info=True)


def _finish(job_id: int, worker_id: str, attempt: int, **values: Any) -> bool:
    with SessionLocal() as db:
        lease = db.scalar(select(JobLease).where(*_owned(job_id, worker_id, attempt)).with_for_update())
        if lease is None:
            db.rollback()
            logger.warning("job %d was taken over by another worker; its outcome here is discarded", job_id)
            return False
        db.delete(lease)
        _record(db, job_id, **values)
        db.commit()
        return True


def run_next(worker_id: str) -> bool:
    """Run one waiting job. Returns False when the queue is empty."""
    with SessionLocal() as db:
        got = claim(db, worker_id)
        if got is None:
            return False
        job = db.get(AnalysisJob, got[0])
        payload = db.scalar(select(JobLease.payload).where(JobLease.job_id == job.id))
        job_type = job.job_type
        data = JobInput(job.id, dict(job.params or {}), gzip.decompress(payload) if payload is not None else None)
    job_id, attempt = got
    stop = threading.Event()
    beat = threading.Thread(target=_heartbeat, args=(job_id, worker_id, attempt, stop), daemon=True)
    beat.start()
    try:
        with SessionLocal() as db:
            result = HANDLERS[job_type](db, data)
        outcome: dict[str, Any] = {"status": "completed", "result": result, "error": None}
    except Exception as exc:  # recorded on the job for the client; a failing handler is not retried
        logger.exception("job %d (%s) failed", job_id, job_type)
        outcome = {"status": "failed", "error": str(exc)[:2000]}
    finally:
        stop.set()
    _finish(job_id, worker_id, attempt, **outcome)
    return True


def new_worker_id() -> str:
    return f"{socket.gethostname()[:60]}:{os.getpid()}:{uuid.uuid4().hex[:8]}"


def work(stop: threading.Event, worker_id: str | None = None) -> None:
    """Run jobs until ``stop`` is set; a job that has started is finished first."""
    worker_id = worker_id or new_worker_id()
    logger.info("job worker %s started", worker_id)
    while not stop.is_set():
        try:
            if run_next(worker_id):
                continue
        except Exception:  # e.g. the database is restarting
            logger.exception("job worker error; retrying")
        stop.wait(get_settings().job_poll_seconds)
    logger.info("job worker %s stopped", worker_id)


def queue_status(db: Session) -> dict[str, Any]:
    now = datetime.now(UTC)
    waiting = db.scalar(select(func.count()).select_from(JobLease).where(JobLease.available_at <= now)) or 0
    running = list(db.scalars(select(JobLease.worker_id).where(JobLease.available_at > now)))
    return {"waiting": waiting, "running": len(running), "active_workers": len({w for w in running if w}),
            "embedded_worker": get_settings().job_embedded_worker}
