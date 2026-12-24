"""Security event ingestion: parse CSV/JSON payloads, validate, normalize,
detect duplicates, extract entities and persist with full provenance.

Uploaded content is treated strictly as data: it is parsed with the standard
``csv``/``json`` modules and never executed or evaluated.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from collections.abc import Callable
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.engine.entities import extract_entities
from app.models import Dataset, ExtractedEntity, SecurityEvent
from app.services.preprocessing_service import RecordRejected, normalize_record

logger = logging.getLogger("causaltrace.ingestion")

MAX_ERRORS_STORED = 100
BATCH = 2000
# Core tables skip per-row ORM bookkeeping for bulk inserts.
_EVENTS = SecurityEvent.__table__
_ENTITIES = ExtractedEntity.__table__
_EVENT_FIELDS = (
    "event_uid", "timestamp", "timestamp_raw", "timestamp_quality", "source", "source_host", "event_type", "severity",
    "user_name", "src_ip", "dst_ip", "dst_port", "device", "process", "parent_process", "file_path", "resource",
    "action", "outcome", "session_id", "bytes_out", "message", "content_hash", "gt_malicious", "gt_incident", "gt_stage",
)


class IngestionError(ValueError):
    pass


@dataclass
class IngestionReport:
    dataset_id: int
    accepted: int = 0
    rejected: int = 0
    duplicates: int = 0
    warnings: int = 0
    errors: list[str] = field(default_factory=list)
    timestamp_quality: dict[str, int] = field(default_factory=dict)
    event_types: dict[str, int] = field(default_factory=dict)


def parse_payload(content: bytes, filename: str) -> list[dict[str, Any]]:
    name = filename.lower()
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise IngestionError("File must be UTF-8 encoded text") from None
    if "\x00" in text:
        raise IngestionError("Binary content is not accepted")
    if name.endswith(".csv"):
        return _parse_csv(text)
    if name.endswith((".json", ".jsonl", ".ndjson")):
        return _parse_json(text)
    raise IngestionError("Unsupported file type; upload .csv, .json, .jsonl or .ndjson")


def _parse_csv(text: str) -> list[dict[str, Any]]:
    try:
        sample = text[:4096]
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|") if sample.strip() else csv.excel
    except csv.Error:
        dialect = csv.excel
    reader = csv.DictReader(io.StringIO(text), dialect=dialect)
    if not reader.fieldnames:
        raise IngestionError("CSV has no header row")
    rows = [dict(r) for r in reader]
    for r in rows:
        r.pop(None, None)  # extra unnamed columns
    return rows


def _parse_json(text: str) -> list[dict[str, Any]]:
    stripped = text.strip()
    if not stripped:
        return []
    if stripped[0] in "[{":
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            for key in ("events", "records", "data", "logs"):
                if isinstance(data.get(key), list):
                    return data[key]
            return [data]
    rows = []
    for i, line in enumerate(stripped.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise IngestionError(f"Invalid JSON on line {i}: {exc.msg}") from None
    return rows


# Live progress of background ingestion jobs, keyed by job id. Kept in memory because the ingesting
# transaction holds SQLite's write lock until it commits; single-process deployments only.
INGEST_PROGRESS: dict[int, dict[str, Any]] = {}

Progress = Callable[[str, int, int], None]


def ingest_records(db: Session, dataset: Dataset, records: list[dict[str, Any]],
                   progress: Progress | None = None) -> IngestionReport:
    report_progress = progress or (lambda phase, done, total: None)
    settings = get_settings()
    if len(records) > settings.max_events_per_upload:
        raise IngestionError(f"Too many records ({len(records)}); limit is {settings.max_events_per_upload}")
    report = IngestionReport(dataset_id=dataset.id)
    now = datetime.now(UTC)
    seen_hashes: dict[str, int] = {}  # content hash -> index of its first occurrence in ``rows``
    rows: list[dict[str, Any]] = []
    first_of: list[int | None] = []
    has_gt = False

    for i, rec in enumerate(records, start=1):
        if i % BATCH == 0:
            report_progress("validating", i, len(records))
        try:
            nr = normalize_record(rec, i, now)
        except RecordRejected as exc:
            report.rejected += 1
            if len(report.errors) < MAX_ERRORS_STORED:
                report.errors.append(str(exc))
            continue
        f = nr.fields
        if nr.warnings:
            report.warnings += len(nr.warnings)
            if len(report.errors) < MAX_ERRORS_STORED:
                report.errors.extend(f"row {i}: {w}" for w in nr.warnings[:2])
        row = {k: f[k] for k in _EVENT_FIELDS}
        row.update(dataset_id=dataset.id, ingested_at=now, is_duplicate=False, duplicate_of=None,
                   raw={"original": nr.raw, "transformations": nr.transformations, "warnings": nr.warnings, "row": i})
        has_gt = has_gt or f["gt_malicious"] is not None
        first = seen_hashes.get(row["content_hash"])
        if first is not None:
            row["is_duplicate"] = True
            report.duplicates += 1
        else:
            seen_hashes[row["content_hash"]] = len(rows)
        rows.append(row)
        first_of.append(first)
        report.accepted += 1
        report.timestamp_quality[row["timestamp_quality"]] = report.timestamp_quality.get(row["timestamp_quality"], 0) + 1
        report.event_types[row["event_type"]] = report.event_types.get(row["event_type"], 0) + 1

    # One executemany per batch instead of one INSERT per event. The dataset is new and written in this
    # transaction only, so its ids in ascending order follow the insertion order of ``rows``.
    for start in range(0, len(rows), BATCH):
        report_progress("saving", start, len(rows))
        db.execute(_EVENTS.insert(), rows[start : start + BATCH])
    ids = list(db.scalars(select(SecurityEvent.id).where(SecurityEvent.dataset_id == dataset.id)
                          .order_by(SecurityEvent.id)))
    dup_links = [{"id": ids[n], "duplicate_of": ids[first]} for n, first in enumerate(first_of) if first is not None]
    for start in range(0, len(dup_links), BATCH):
        db.execute(update(SecurityEvent), dup_links[start : start + BATCH])
    entities: list[dict[str, Any]] = []
    for n, (event_id, row) in enumerate(zip(ids, rows, strict=True)):
        if n % BATCH == 0:
            report_progress("entities", n, len(rows))
        for ent in extract_entities(
            user=row["user_name"], src_ip=row["src_ip"], dst_ip=row["dst_ip"], device=row["device"],
            process=row["process"], parent_process=row["parent_process"], file_path=row["file_path"],
            resource=row["resource"], session_id=row["session_id"],
        ):
            original = _original_entity_value(row["raw"], ent.entity_type, ent.role)
            unchanged = original in (None, ent.raw_value)
            entities.append({
                "event_id": event_id, "entity_type": ent.entity_type, "value": ent.value,
                "raw_value": original or ent.raw_value, "role": ent.role,
                "match_confidence": ent.match_confidence if unchanged else min(ent.match_confidence, 0.9),
                "normalization": ent.normalization if unchanged else "normalized_at_ingest",
            })
        if len(entities) >= BATCH:
            db.execute(_ENTITIES.insert(), entities)
            entities = []
    if entities:
        db.execute(_ENTITIES.insert(), entities)

    report_progress("finishing", len(rows), len(rows))
    dataset.record_count = report.accepted
    dataset.rejected_count = report.rejected
    dataset.duplicate_count = report.duplicates
    dataset.validation_errors = report.errors
    dataset.has_ground_truth = has_gt
    dataset.status = "completed" if report.accepted else "failed"
    db.commit()
    logger.info("dataset %s ingested accepted=%s rejected=%s dup=%s", dataset.id, report.accepted, report.rejected,
                report.duplicates)
    return report


_ROLE_TO_RAW_KEYS = {
    ("user", "actor"): ("user", "user_name", "username", "account", "src_user", "principal"),
    ("device", "host"): ("device", "host", "hostname", "computer", "device_name", "endpoint"),
}


def _original_entity_value(raw: dict[str, Any] | None, etype: str, role: str) -> str | None:
    keys = _ROLE_TO_RAW_KEYS.get((etype, role))
    if not keys:
        return None
    original = (raw or {}).get("original", {})
    lower = {str(k).lower(): v for k, v in original.items()}
    for k in keys:
        if lower.get(k):
            return str(lower[k])[:500]
    return None


def prepare_upload(
    db: Session, *, name: str, description: str, filename: str, content: bytes, user_id: int | None
) -> tuple[Dataset, list[dict[str, Any]]]:
    """Parse the payload and create its dataset row (status ``processing``); records are not stored yet."""
    records = parse_payload(content, filename)
    if not records:
        raise IngestionError("File contains no records")
    ds = Dataset(
        name=name[:200],
        description=description[:2000],
        source_type="upload_csv" if filename.lower().endswith(".csv") else "upload_json",
        original_filename=filename[:255],
        file_sha256=hashlib.sha256(content).hexdigest(),
        status="processing",
        uploaded_by=user_id,
    )
    db.add(ds)
    db.flush()
    return ds, records


def create_dataset_from_upload(
    db: Session, *, name: str, description: str, filename: str, content: bytes, user_id: int | None
) -> tuple[Dataset, IngestionReport]:
    ds, records = prepare_upload(db, name=name, description=description, filename=filename, content=content,
                                 user_id=user_id)
    try:
        report = ingest_records(db, ds, records)
    except Exception:
        db.rollback()
        raise
    return ds, report


def run_ingest_job(job_id: int, dataset_id: int, records: list[dict[str, Any]]) -> None:
    """Background ingestion of an already-parsed upload; progress is published in ``INGEST_PROGRESS``."""
    from app.core.database import session_scope
    from app.models import AnalysisJob

    def progress(phase: str, done: int, total: int) -> None:
        INGEST_PROGRESS[job_id] = {"phase": phase, "done": done, "total": total}

    progress("validating", 0, len(records))
    with session_scope() as db:
        job = db.get(AnalysisJob, job_id)
        job.status, job.started_at = "running", datetime.now(UTC)
        db.commit()
        try:
            report = ingest_records(db, db.get(Dataset, dataset_id), records, progress)
            job = db.get(AnalysisJob, job_id)
            job.status, job.result = "completed", {"report": report.__dict__}
        except Exception as exc:  # recorded on the job and the dataset for the client
            db.rollback()
            logger.exception("ingestion job %s failed", job_id)
            job, ds = db.get(AnalysisJob, job_id), db.get(Dataset, dataset_id)
            job.status, job.error = "failed", str(exc)[:2000]
            if ds is not None:
                ds.status = "failed"
        job.finished_at = datetime.now(UTC)
    INGEST_PROGRESS.pop(job_id, None)
