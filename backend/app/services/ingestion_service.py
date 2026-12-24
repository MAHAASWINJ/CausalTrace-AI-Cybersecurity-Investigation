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
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.engine.entities import extract_entities
from app.models import Dataset, ExtractedEntity, SecurityEvent
from app.services.preprocessing_service import RecordRejected, normalize_record

logger = logging.getLogger("causaltrace.ingestion")

MAX_ERRORS_STORED = 100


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


def ingest_records(db: Session, dataset: Dataset, records: list[dict[str, Any]]) -> IngestionReport:
    settings = get_settings()
    if len(records) > settings.max_events_per_upload:
        raise IngestionError(f"Too many records ({len(records)}); limit is {settings.max_events_per_upload}")
    report = IngestionReport(dataset_id=dataset.id)
    now = datetime.now(UTC)
    seen_hashes: dict[str, SecurityEvent] = {}
    pending: list[tuple[SecurityEvent, Any]] = []
    has_gt = False

    for i, rec in enumerate(records, start=1):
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
        ev = SecurityEvent(
            dataset_id=dataset.id,
            event_uid=f["event_uid"],
            timestamp=f["timestamp"],
            timestamp_raw=f["timestamp_raw"],
            timestamp_quality=f["timestamp_quality"],
            source=f["source"],
            source_host=f["source_host"],
            event_type=f["event_type"],
            severity=f["severity"],
            user_name=f["user_name"],
            src_ip=f["src_ip"],
            dst_ip=f["dst_ip"],
            dst_port=f["dst_port"],
            device=f["device"],
            process=f["process"],
            parent_process=f["parent_process"],
            file_path=f["file_path"],
            resource=f["resource"],
            action=f["action"],
            outcome=f["outcome"],
            session_id=f["session_id"],
            bytes_out=f["bytes_out"],
            message=f["message"],
            raw={"original": nr.raw, "transformations": nr.transformations, "warnings": nr.warnings, "row": i},
            content_hash=f["content_hash"],
            gt_malicious=f["gt_malicious"],
            gt_incident=f["gt_incident"],
            gt_stage=f["gt_stage"],
            ingested_at=now,
        )
        has_gt = has_gt or f["gt_malicious"] is not None
        first = seen_hashes.get(ev.content_hash)
        if first is not None:
            ev.is_duplicate = True
            report.duplicates += 1
        else:
            seen_hashes[ev.content_hash] = ev
        pending.append((ev, first))
        report.accepted += 1
        report.timestamp_quality[ev.timestamp_quality] = report.timestamp_quality.get(ev.timestamp_quality, 0) + 1
        report.event_types[ev.event_type] = report.event_types.get(ev.event_type, 0) + 1

    batch = 1000
    for start in range(0, len(pending), batch):
        chunk = pending[start : start + batch]
        db.add_all([ev for ev, _ in chunk])
        db.flush()
        for ev, first in chunk:
            if first is not None:
                ev.duplicate_of = first.id
            for ent in extract_entities(
                user=ev.user_name, src_ip=ev.src_ip, dst_ip=ev.dst_ip, device=ev.device, process=ev.process,
                parent_process=ev.parent_process, file_path=ev.file_path, resource=ev.resource, session_id=ev.session_id,
            ):
                original = _original_entity_value(ev, ent.entity_type, ent.role)
                db.add(ExtractedEntity(
                    event_id=ev.id, entity_type=ent.entity_type, value=ent.value,
                    raw_value=original or ent.raw_value, role=ent.role,
                    match_confidence=ent.match_confidence if original in (None, ent.raw_value) else min(ent.match_confidence, 0.9),
                    normalization=ent.normalization if original in (None, ent.raw_value) else "normalized_at_ingest",
                ))
        db.flush()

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


def _original_entity_value(ev: SecurityEvent, etype: str, role: str) -> str | None:
    keys = _ROLE_TO_RAW_KEYS.get((etype, role))
    if not keys:
        return None
    original = (ev.raw or {}).get("original", {})
    lower = {str(k).lower(): v for k, v in original.items()}
    for k in keys:
        if lower.get(k):
            return str(lower[k])[:500]
    return None


def create_dataset_from_upload(
    db: Session, *, name: str, description: str, filename: str, content: bytes, user_id: int | None
) -> tuple[Dataset, IngestionReport]:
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
    try:
        report = ingest_records(db, ds, records)
    except Exception:
        db.rollback()
        raise
    return ds, report
