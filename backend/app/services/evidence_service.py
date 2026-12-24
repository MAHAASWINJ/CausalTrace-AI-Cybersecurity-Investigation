"""Conversion between ORM rows and engine Evidence objects."""
from __future__ import annotations

from collections.abc import Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.engine.types import Evidence
from app.models import Anomaly, ExtractedEntity, ModelVersion, SecurityEvent


def active_model(db: Session) -> ModelVersion | None:
    return db.scalar(select(ModelVersion).where(ModelVersion.is_active.is_(True)).order_by(ModelVersion.id.desc()))


def anomaly_map(db: Session, event_ids: Iterable[int], model_id: int | None = None) -> dict[int, Anomaly]:
    ids = list(event_ids)
    if not ids:
        return {}
    if model_id is None:
        m = active_model(db)
        model_id = m.id if m else None
    if model_id is None:
        return {}
    out: dict[int, Anomaly] = {}
    for i in range(0, len(ids), 900):
        for a in db.scalars(select(Anomaly).where(Anomaly.model_version_id == model_id,
                                                  Anomaly.event_id.in_(ids[i:i + 900]))):
            out[a.event_id] = a
    return out


def to_evidence(ev: SecurityEvent, anomaly: Anomaly | None = None) -> Evidence:
    return Evidence(
        id=ev.id, timestamp=ev.timestamp, event_type=ev.event_type, source=ev.source,
        timestamp_quality=ev.timestamp_quality, severity=ev.severity, user=ev.user_name, src_ip=ev.src_ip,
        dst_ip=ev.dst_ip, dst_port=ev.dst_port, device=ev.device, process=ev.process,
        parent_process=ev.parent_process, file_path=ev.file_path, resource=ev.resource, action=ev.action,
        outcome=ev.outcome, session_id=ev.session_id, bytes_out=ev.bytes_out, message=ev.message,
        is_duplicate=ev.is_duplicate, duplicate_of=ev.duplicate_of,
        anomaly_score=anomaly.score if anomaly else None, is_anomaly=bool(anomaly and anomaly.is_anomaly),
        event_uid=ev.event_uid,
    )


def load_evidence(db: Session, events: list[SecurityEvent]) -> list[Evidence]:
    amap = anomaly_map(db, [e.id for e in events])
    return [to_evidence(e, amap.get(e.id)) for e in events]


def entity_confidence(db: Session, event_ids: list[int]) -> dict[int, float]:
    out: dict[int, float] = {}
    for i in range(0, len(event_ids), 900):
        for ent in db.scalars(select(ExtractedEntity).where(ExtractedEntity.event_id.in_(event_ids[i:i + 900]))):
            out[ent.event_id] = min(out.get(ent.event_id, 1.0), ent.match_confidence)
    return out


def serialize_event(ev: SecurityEvent, anomaly: Anomaly | None = None, brief: bool = True) -> dict:
    d = {
        "id": ev.id, "dataset_id": ev.dataset_id, "event_uid": ev.event_uid,
        "timestamp": ev.timestamp.isoformat() if ev.timestamp else None, "timestamp_quality": ev.timestamp_quality,
        "source": ev.source, "event_type": ev.event_type, "severity": ev.severity, "user": ev.user_name,
        "src_ip": ev.src_ip, "dst_ip": ev.dst_ip, "dst_port": ev.dst_port, "device": ev.device,
        "process": ev.process, "file_path": ev.file_path, "resource": ev.resource, "outcome": ev.outcome,
        "session_id": ev.session_id, "bytes_out": ev.bytes_out, "message": ev.message,
        "is_duplicate": ev.is_duplicate, "duplicate_of": ev.duplicate_of,
        "anomaly_score": round(anomaly.score, 4) if anomaly else None,
        "is_anomaly": bool(anomaly and anomaly.is_anomaly), "risk_level": anomaly.risk_level if anomaly else None,
    }
    if not brief:
        d.update({
            "parent_process": ev.parent_process, "action": ev.action, "source_host": ev.source_host,
            "timestamp_raw": ev.timestamp_raw, "content_hash": ev.content_hash,
            "ingested_at": ev.ingested_at.isoformat() if ev.ingested_at else None,
            "provenance": {
                "dataset_id": ev.dataset_id, "row": (ev.raw or {}).get("row"),
                "original": (ev.raw or {}).get("original", {}),
                "transformations": (ev.raw or {}).get("transformations", []),
                "warnings": (ev.raw or {}).get("warnings", []),
            },
            "entities": [{"type": x.entity_type, "value": x.value, "raw_value": x.raw_value, "role": x.role,
                          "match_confidence": x.match_confidence, "normalization": x.normalization}
                         for x in ev.entities],
            "anomaly": {"score": anomaly.score, "raw_score": anomaly.raw_score, "risk_level": anomaly.risk_level,
                        "is_anomaly": anomaly.is_anomaly, "explanation": anomaly.explanation,
                        "contributions": anomaly.feature_contributions, "model_version_id": anomaly.model_version_id}
            if anomaly else None,
        })
    return d
