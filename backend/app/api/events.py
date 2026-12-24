"""Datasets (ingestion) and the security-event explorer."""
from __future__ import annotations

from datetime import datetime
from typing import Literal

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, Query, Request, UploadFile, status
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import asc, desc, func, or_, select
from sqlalchemy.orm import Session, selectinload

from app.core.config import get_settings
from app.core.database import get_db
from app.core.deps import require_analyst, require_viewer
from app.models import AnalysisJob, Anomaly, Dataset, SecurityEvent, User
from app.research.synthetic import generate
from app.schemas import GenerateRequest, Page
from app.services.audit_service import audit
from app.services.evidence_service import active_model, anomaly_map, serialize_event
from app.services.ingestion_service import (
    INGEST_PROGRESS,
    IngestionError,
    create_dataset_from_upload,
    ingest_records,
    prepare_upload,
    run_ingest_job,
)

router = APIRouter(tags=["events"])
SORTABLE = {"timestamp": SecurityEvent.timestamp, "severity": SecurityEvent.severity, "event_type": SecurityEvent.event_type,
            "source": SecurityEvent.source, "user": SecurityEvent.user_name, "id": SecurityEvent.id}


def serialize_dataset(d: Dataset) -> dict:
    return {"id": d.id, "name": d.name, "description": d.description, "source_type": d.source_type,
            "original_filename": d.original_filename, "file_sha256": d.file_sha256, "status": d.status,
            "record_count": d.record_count, "rejected_count": d.rejected_count, "duplicate_count": d.duplicate_count,
            "validation_errors": d.validation_errors[:50], "scenario": d.scenario, "seed": d.seed,
            "has_ground_truth": d.has_ground_truth, "uploaded_by": d.uploaded_by, "created_at": d.created_at.isoformat()}


async def _read_limited(upload: UploadFile, limit: int) -> bytes:
    chunks, size = [], 0
    while chunk := await upload.read(1 << 20):
        size += len(chunk)
        if size > limit:
            raise HTTPException(413, f"File exceeds {limit // (1 << 20)} MB limit")
        chunks.append(chunk)
    return b"".join(chunks)


@router.post("/datasets/upload", status_code=status.HTTP_201_CREATED)
async def upload_dataset(request: Request, background_tasks: BackgroundTasks, file: UploadFile = File(...),
                         name: str = Form(default=""), description: str = Form(default=""),
                         background: bool = Form(default=False), user: User = Depends(require_analyst),
                         db: Session = Depends(get_db)) -> dict:
    settings = get_settings()
    filename = (file.filename or "upload").replace("\\", "/").split("/")[-1][:255]
    content = await _read_limited(file, settings.max_upload_mb * 1024 * 1024)
    if background:
        # Validate the file now, store its events in a background job and let the client poll for progress.
        try:
            ds, records = await run_in_threadpool(prepare_upload, db, name=name.strip() or filename,
                                                  description=description, filename=filename, content=content,
                                                  user_id=user.id)
        except IngestionError as exc:
            audit(db, "dataset.upload", user_id=user.id, request=request, status="failure",
                  details={"filename": filename, "error": str(exc)})
            raise HTTPException(422, str(exc)) from None
        job = AnalysisJob(job_type="ingestion", params={"dataset_id": ds.id, "n_records": len(records)},
                          created_by=user.id)
        db.add(job)
        db.commit()
        INGEST_PROGRESS[job.id] = {"phase": "queued", "done": 0, "total": len(records)}
        background_tasks.add_task(run_ingest_job, job.id, ds.id, records)
        audit(db, "dataset.upload", user_id=user.id, request=request, resource_type="dataset", resource_id=ds.id,
              details={"filename": filename, "records": len(records), "background": True})
        return {"dataset": serialize_dataset(ds), "job_id": job.id}
    try:
        # Ingestion is CPU and database bound; running it off the event loop keeps other requests responsive.
        ds, report = await run_in_threadpool(create_dataset_from_upload, db, name=name.strip() or filename,
                                             description=description, filename=filename, content=content,
                                             user_id=user.id)
    except IngestionError as exc:
        audit(db, "dataset.upload", user_id=user.id, request=request, status="failure",
              details={"filename": filename, "error": str(exc)})
        raise HTTPException(422, str(exc)) from None
    audit(db, "dataset.upload", user_id=user.id, request=request, resource_type="dataset", resource_id=ds.id,
          details={"filename": filename, "accepted": report.accepted, "rejected": report.rejected})
    return {"dataset": serialize_dataset(ds), "report": report.__dict__}


@router.get("/datasets/jobs/{job_id}")
def ingest_job(job_id: int, _: User = Depends(require_viewer), db: Session = Depends(get_db)) -> dict:
    j = db.get(AnalysisJob, job_id)
    if j is None or j.job_type != "ingestion":
        raise HTTPException(404, "Job not found")
    ds = db.get(Dataset, j.params.get("dataset_id"))
    return {"id": j.id, "status": j.status, "error": j.error, "progress": INGEST_PROGRESS.get(j.id),
            "report": (j.result or {}).get("report"), "dataset": serialize_dataset(ds) if ds else None}


@router.post("/datasets/generate", status_code=status.HTTP_201_CREATED)
def generate_dataset(body: GenerateRequest, request: Request, user: User = Depends(require_analyst),
                     db: Session = Depends(get_db)) -> dict:
    g = generate(body.scenario, seed=body.seed, days=body.days, n_users=body.n_users)
    ds = Dataset(name=body.name or f"Synthetic · {body.scenario} · seed {body.seed}",
                 description=f"Synthetic '{body.scenario}' scenario (seed {body.seed}, {body.days} days, "
                             f"{body.n_users} users). Ground-truth labels included for evaluation only.",
                 source_type="synthetic", scenario=body.scenario, seed=body.seed, status="processing", uploaded_by=user.id)
    db.add(ds)
    db.flush()
    report = ingest_records(db, ds, g.records)
    audit(db, "dataset.generate", user_id=user.id, request=request, resource_type="dataset", resource_id=ds.id,
          details={"scenario": body.scenario, "seed": body.seed})
    return {"dataset": serialize_dataset(ds), "report": report.__dict__, "truth": g.truth}


@router.get("/datasets")
def list_datasets(_: User = Depends(require_viewer), db: Session = Depends(get_db)) -> list[dict]:
    return [serialize_dataset(d) for d in db.scalars(select(Dataset).order_by(Dataset.id.desc()))]


@router.get("/datasets/{dataset_id}")
def get_dataset(dataset_id: int, _: User = Depends(require_viewer), db: Session = Depends(get_db)) -> dict:
    d = db.get(Dataset, dataset_id)
    if not d:
        raise HTTPException(404, "Dataset not found")
    by_type = dict(db.execute(select(SecurityEvent.event_type, func.count()).where(SecurityEvent.dataset_id == d.id)
                              .group_by(SecurityEvent.event_type)).all())
    by_source = dict(db.execute(select(SecurityEvent.source, func.count()).where(SecurityEvent.dataset_id == d.id)
                                .group_by(SecurityEvent.source)).all())
    return {**serialize_dataset(d), "event_types": by_type, "sources": by_source}


@router.delete("/datasets/{dataset_id}", status_code=204)
def delete_dataset(dataset_id: int, request: Request, user: User = Depends(require_analyst),
                   db: Session = Depends(get_db)) -> None:
    d = db.get(Dataset, dataset_id)
    if not d:
        raise HTTPException(404, "Dataset not found")
    if d.uploaded_by != user.id and user.role_name != "admin":
        raise HTTPException(403, "Only the uploader or an administrator can delete a dataset")
    db.delete(d)
    db.commit()
    audit(db, "dataset.delete", user_id=user.id, request=request, resource_type="dataset", resource_id=dataset_id)


@router.get("/events", response_model=Page)
def list_events(
    q: str | None = Query(default=None, max_length=200),
    dataset_id: int | None = None,
    severity: list[str] | None = Query(default=None),
    event_type: list[str] | None = Query(default=None),
    source: list[str] | None = Query(default=None),
    user: str | None = Query(default=None, max_length=128),
    ip: str | None = Query(default=None, max_length=64),
    device: str | None = Query(default=None, max_length=128),
    start: datetime | None = None,
    end: datetime | None = None,
    anomalous: bool | None = None,
    sort: str = Query(default="timestamp"),
    order: Literal["asc", "desc"] = "desc",
    page: int = Query(default=1, ge=1, le=100000),
    page_size: int = Query(default=50, ge=1, le=500),
    _: User = Depends(require_viewer),
    db: Session = Depends(get_db),
) -> Page:
    stmt = select(SecurityEvent)
    conds = []
    if dataset_id:
        conds.append(SecurityEvent.dataset_id == dataset_id)
    if severity:
        conds.append(SecurityEvent.severity.in_(severity))
    if event_type:
        conds.append(SecurityEvent.event_type.in_(event_type))
    if source:
        conds.append(SecurityEvent.source.in_(source))
    if user:
        conds.append(SecurityEvent.user_name == user.lower())
    if ip:
        conds.append(or_(SecurityEvent.src_ip == ip, SecurityEvent.dst_ip == ip))
    if device:
        conds.append(SecurityEvent.device == device.lower())
    if start:
        conds.append(SecurityEvent.timestamp >= start)
    if end:
        conds.append(SecurityEvent.timestamp <= end)
    if q:  # parameterised LIKE; wildcards in user input are escaped
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        conds.append(or_(*[c.ilike(like, escape="\\") for c in (
            SecurityEvent.message, SecurityEvent.process, SecurityEvent.user_name, SecurityEvent.device,
            SecurityEvent.src_ip, SecurityEvent.dst_ip, SecurityEvent.file_path, SecurityEvent.event_uid)]))
    model = active_model(db)
    if anomalous is not None:
        if model is None:
            raise HTTPException(409, "No active anomaly model; train one first")
        sub = select(Anomaly.event_id).where(Anomaly.model_version_id == model.id, Anomaly.is_anomaly.is_(True))
        conds.append(SecurityEvent.id.in_(sub) if anomalous else SecurityEvent.id.not_in(sub))
    stmt = stmt.where(*conds)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    col = SORTABLE.get(sort, SecurityEvent.timestamp)
    stmt = stmt.order_by(desc(col) if order == "desc" else asc(col), SecurityEvent.id).offset((page - 1) * page_size).limit(page_size)
    rows = list(db.scalars(stmt))
    amap = anomaly_map(db, [e.id for e in rows])
    return Page(items=[serialize_event(e, amap.get(e.id)) for e in rows], total=total, page=page, page_size=page_size)


@router.get("/events/facets")
def facets(dataset_id: int | None = None, _: User = Depends(require_viewer), db: Session = Depends(get_db)) -> dict:
    def grp(col):
        s = select(col, func.count()).group_by(col)
        if dataset_id:
            s = s.where(SecurityEvent.dataset_id == dataset_id)
        return {str(k): v for k, v in db.execute(s).all() if k is not None}

    return {"event_type": grp(SecurityEvent.event_type), "severity": grp(SecurityEvent.severity),
            "source": grp(SecurityEvent.source)}


@router.get("/events/{event_id}")
def get_event(event_id: int, _: User = Depends(require_viewer), db: Session = Depends(get_db)) -> dict:
    ev = db.scalar(select(SecurityEvent).options(selectinload(SecurityEvent.entities)).where(SecurityEvent.id == event_id))
    if not ev:
        raise HTTPException(404, "Event not found")
    amap = anomaly_map(db, [ev.id])
    return serialize_event(ev, amap.get(ev.id), brief=False)
