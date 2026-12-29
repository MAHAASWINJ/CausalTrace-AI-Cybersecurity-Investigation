"""Work that runs on the job queue. Importing this module registers the handlers.

A job can run again if its worker died, so every handler replaces or detects its earlier output.
"""
from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AnalysisJob, Dataset, Investigation, KnowledgeDocument, ModelVersion
from app.services import anomaly_service, ingestion_service, investigation_service, knowledge_service
from app.services.job_queue import JobInput, enqueue, handler


@handler("anomaly_detection")
def anomaly_detection(db: Session, job: JobInput) -> dict[str, Any]:
    model = db.get(ModelVersion, job.params["model_version_id"])
    if model is None:
        raise anomaly_service.AnomalyServiceError("the model no longer exists")
    return anomaly_service.detect(db, job.params["dataset_id"], model)


@handler("reconstruction")
def reconstruction(db: Session, job: JobInput) -> dict[str, Any]:
    inv = db.get(Investigation, job.params["investigation_id"])
    if inv is None:
        raise investigation_service.InvestigationError("the investigation no longer exists")
    return investigation_service.reconstruct_investigation(db, inv)


def _mark_dataset_failed(db: Session, params: dict[str, Any]) -> None:
    ds = db.get(Dataset, params["dataset_id"])
    if ds is not None and ds.status == "processing":
        ds.status = "failed"


@handler("ingestion", on_failure=_mark_dataset_failed)
def ingestion(db: Session, job: JobInput) -> dict[str, Any]:
    # The row lock makes a second worker wait for the first one's transaction (PostgreSQL), and the status
    # then shows whether the events are already stored.
    ds = db.scalar(select(Dataset).where(Dataset.id == job.params["dataset_id"]).with_for_update())
    if ds is None:
        raise ingestion_service.IngestionError("the dataset no longer exists")
    if ds.status != "processing":
        return {"report": ingestion_service.stored_report(ds)}
    records = ingestion_service.parse_payload(job.payload or b"", ds.original_filename or "upload.json")
    job.progress("validating", 0, len(records))
    return {"report": ingestion_service.ingest_records(db, ds, records, job.progress).__dict__}


@handler("knowledge_reindex")
def knowledge_reindex(db: Session, job: JobInput) -> dict[str, Any]:
    ids = knowledge_service.stale_documents(db)
    for n, doc_id in enumerate(ids, start=1):
        doc = db.get(KnowledgeDocument, doc_id)
        if doc is not None:
            knowledge_service.reindex(db, doc)
        job.progress("embedding", n, len(ids))
    return {"reindexed": len(ids)}


def reindex_if_needed(db: Session) -> bool:
    """Queue a re-embedding when documents were embedded by another model, unless one is already waiting."""
    pending = db.scalar(select(AnalysisJob.id).where(AnalysisJob.job_type == "knowledge_reindex",
                                                     AnalysisJob.status.in_(("queued", "running"))).limit(1))
    if pending or not knowledge_service.stale_documents(db):
        return False
    enqueue(db, "knowledge_reindex", {})
    return True
