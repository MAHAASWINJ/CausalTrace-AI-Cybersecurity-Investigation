"""Offline helpers shared by the research evaluation and the tests: generate a
scenario, normalize it exactly like ingestion does, score it with a detector
trained on a *separate* normal-only dataset, and convert to Evidence."""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import UTC, datetime

from app.engine.types import Evidence
from app.ml.anomaly_detector import AnomalyDetector, DetectorConfig
from app.ml.feature_extractor import events_to_frame, extract_features
from app.research.synthetic import GeneratedDataset, generate
from app.services.preprocessing_service import normalize_record


@dataclass
class LabelledScenario:
    dataset: GeneratedDataset
    evidence: list[Evidence]
    labels: dict[int, bool]          # event id -> malicious
    incident_of: dict[int, str | None]
    stage_of: dict[int, str | None]


def normalized_rows(ds: GeneratedDataset, now: datetime | None = None) -> list[dict]:
    now = now or datetime(2027, 1, 1, tzinfo=UTC)
    rows, seen = [], {}
    for i, rec in enumerate(ds.records, start=1):
        f = normalize_record(rec, i, now).fields
        f["id"] = i
        f["user"] = f.pop("user_name")
        first = seen.get(f["content_hash"])
        f["is_duplicate"] = first is not None
        f["duplicate_of"] = first
        if first is None:
            seen[f["content_hash"]] = i
        rows.append(f)
    return rows


def to_evidence(row: dict, anomaly_score: float | None = None, is_anomaly: bool = False) -> Evidence:
    return Evidence(
        id=row["id"], timestamp=row["timestamp"], event_type=row["event_type"], source=row["source"],
        timestamp_quality=row["timestamp_quality"], severity=row["severity"], user=row.get("user"),
        src_ip=row.get("src_ip"), dst_ip=row.get("dst_ip"), dst_port=row.get("dst_port"), device=row.get("device"),
        process=row.get("process"), parent_process=row.get("parent_process"), file_path=row.get("file_path"),
        resource=row.get("resource"), action=row.get("action"), outcome=row.get("outcome"),
        session_id=row.get("session_id"), bytes_out=row.get("bytes_out"), message=row.get("message"),
        is_duplicate=row.get("is_duplicate", False), duplicate_of=row.get("duplicate_of"),
        anomaly_score=anomaly_score, is_anomaly=is_anomaly, event_uid=row.get("event_uid"),
    )


def train_detector(seed: int = 1000, config: DetectorConfig | None = None, days: int = 3) -> AnomalyDetector:
    rows = normalized_rows(generate("normal", seed=seed, days=days))
    return AnomalyDetector(config or DetectorConfig()).fit(extract_features(events_to_frame(rows)))


def load_scenario(scenario: str, seed: int, detector: AnomalyDetector | None, days: int = 3) -> LabelledScenario:
    ds = generate(scenario, seed=seed, days=days)
    rows = normalized_rows(ds)
    evidence = [to_evidence(r) for r in rows]
    if detector is not None:
        res = detector.score(extract_features(events_to_frame(rows)))
        by_id = {i: (float(n), bool(a)) for i, n, a in zip(res.event_ids, res.normalized, res.is_anomaly, strict=True)}
        evidence = [replace(e, anomaly_score=by_id[e.id][0], is_anomaly=by_id[e.id][1]) for e in evidence]
    return LabelledScenario(
        ds, evidence, {r["id"]: bool(r["gt_malicious"]) for r in rows},
        {r["id"]: r["gt_incident"] for r in rows}, {r["id"]: r["gt_stage"] for r in rows},
    )
