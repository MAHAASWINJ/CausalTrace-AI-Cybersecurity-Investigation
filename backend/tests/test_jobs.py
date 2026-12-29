"""The job queue: exclusive claims, recovery from dead workers, and separate worker processes."""
from __future__ import annotations

import io
import os
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import update

from app.core.config import get_settings
from app.core.database import SessionLocal
from app.models import AnalysisJob, Dataset, JobLease
from app.services import job_queue as q
from tests.conftest import run_jobs


@pytest.fixture
def probe(client, monkeypatch):
    run_jobs()  # nothing left over from other tests
    calls: list[dict] = []
    monkeypatch.setitem(q.HANDLERS, "probe", lambda _db, job: calls.append(job.params) or {"ok": True})
    return calls


def _enqueue(job_type: str = "probe", **params) -> int:
    with SessionLocal() as db:
        return q.enqueue(db, job_type, params).id


def _job(job_id: int) -> AnalysisJob:
    with SessionLocal() as db:
        return db.get(AnalysisJob, job_id)


def _expire(job_id: int) -> None:
    with SessionLocal() as db:
        db.execute(update(JobLease).where(JobLease.job_id == job_id).values(
            available_at=datetime.now(UTC) - timedelta(seconds=1)))
        db.commit()


def test_competing_workers_run_every_job_exactly_once(probe):
    ids = [_enqueue(n=i) for i in range(24)]

    def worker(name: str) -> None:
        while q.run_next(name):
            pass

    threads = [threading.Thread(target=worker, args=(f"w{i}",)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert sorted(c["n"] for c in probe) == list(range(24))
    assert {_job(i).status for i in ids} == {"completed"}


def test_job_of_a_dead_worker_is_taken_over_and_its_late_result_is_discarded(probe):
    job_id = _enqueue(n=1)
    with SessionLocal() as db:
        assert q.claim(db, "dead") == (job_id, 1)
        assert q.claim(db, "other") is None  # leased
    _expire(job_id)
    assert q.run_next("other") and _job(job_id).status == "completed"
    assert q._finish(job_id, "dead", 1, status="failed", error="late") is False
    assert _job(job_id).status == "completed" and _job(job_id).error is None


def test_job_that_keeps_killing_its_worker_is_given_up(probe):
    job_id = _enqueue(n=1)
    for attempt in range(1, get_settings().job_max_attempts + 1):
        with SessionLocal() as db:
            assert q.claim(db, "w") == (job_id, attempt)
        _expire(job_id)
    assert q.run_next("w") is False
    assert _job(job_id).status == "failed" and "gave up after 3 attempts" in _job(job_id).error
    assert probe == []


def test_heartbeat_keeps_a_long_job(probe, monkeypatch):
    monkeypatch.setattr(get_settings(), "job_lease_seconds", 0.6)
    stolen = []

    def slow(_db, _job):
        time.sleep(1.5)
        with SessionLocal() as db:
            stolen.append(q.claim(db, "thief"))
        return {}

    monkeypatch.setitem(q.HANDLERS, "probe", slow)
    job_id = _enqueue()
    assert q.run_next("owner")
    assert stolen == [None] and _job(job_id).status == "completed"


def test_failed_ingestion_marks_its_dataset(client, analyst):
    run_jobs()
    r = client.post("/api/v1/datasets/upload", headers=analyst, data={"background": "true"},
                    files={"file": ("x.csv", io.BytesIO(b"timestamp,event_type,user\n2026-11-01T10:00:00Z,logout,u\n"), "text/csv")})
    body = r.json()
    with SessionLocal() as db:
        db.execute(update(JobLease).where(JobLease.job_id == body["job_id"]).values(attempts=99))
        db.commit()
    run_jobs()
    with SessionLocal() as db:
        assert db.get(Dataset, body["dataset"]["id"]).status == "failed"
    assert client.get(f"/api/v1/datasets/jobs/{body['job_id']}", headers=analyst).json()["status"] == "failed"


def test_separate_worker_process_ingests_an_upload_once(client, analyst):
    """The API only stores the file; another process, which shares nothing but the database, ingests it."""
    rows = "timestamp,event_type,user,src_ip\n" + "\n".join(
        f"2026-11-01T10:{i % 60:02d}:{i // 60:02d}Z,login_success,u{i % 5},10.0.0.{i % 9}" for i in range(120))
    body = client.post("/api/v1/datasets/upload", headers=analyst, data={"background": "true"},
                       files={"file": ("w.csv", io.BytesIO(rows.encode()), "text/csv")}).json()
    worker = subprocess.Popen([sys.executable, "-m", "app.worker"], cwd=Path(__file__).parents[1], env=os.environ.copy())
    try:
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and _job(body["job_id"]).status in ("queued", "running"):
            time.sleep(0.3)
    finally:
        worker.terminate()
        worker.wait(20)
    job = client.get(f"/api/v1/datasets/jobs/{body['job_id']}", headers=analyst).json()
    assert job["status"] == "completed" and job["report"]["accepted"] == 120, job
    # the same job delivered again does not store the events twice
    with SessionLocal() as db:
        again = q.HANDLERS["ingestion"](db, q.JobInput(body["job_id"], {"dataset_id": body["dataset"]["id"]}, rows.encode()))
    assert again["report"]["accepted"] == 120
    total = client.get(f"/api/v1/events?dataset_id={body['dataset']['id']}", headers=analyst).json()["total"]
    assert total == 120
