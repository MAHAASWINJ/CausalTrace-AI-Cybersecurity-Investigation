"""Anomaly detection service: training, versioning, detection and evaluation."""
from __future__ import annotations

import logging
import time
from datetime import UTC, datetime

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.ml.anomaly_detector import AnomalyDetector, DetectorConfig, explanation_text, risk_level
from app.ml.feature_extractor import events_to_frame, extract_features
from app.ml.model_evaluation import accuracy_from_confusion, classification_metrics
from app.models import Anomaly, Dataset, ModelEvaluation, ModelVersion, SecurityEvent

logger = logging.getLogger("causaltrace.anomaly")

MAX_EXPLAINED = 400  # occlusion attribution is computed for the highest-scoring events


class AnomalyServiceError(ValueError):
    pass


def _events(db: Session, dataset_ids: list[int]) -> list[SecurityEvent]:
    if not dataset_ids:
        raise AnomalyServiceError("at least one dataset is required")
    return list(db.scalars(select(SecurityEvent).where(SecurityEvent.dataset_id.in_(dataset_ids))
                           .order_by(SecurityEvent.timestamp, SecurityEvent.id)))


def _next_version(db: Session, name: str) -> str:
    n = db.scalar(select(func.count()).select_from(ModelVersion).where(ModelVersion.name == name)) or 0
    return f"v{n + 1}"


def train(db: Session, dataset_ids: list[int], config: DetectorConfig, *, name: str = "isolation-forest",
          user_id: int | None = None, activate: bool = True) -> ModelVersion:
    events = _events(db, dataset_ids)
    if len(events) < 20:
        raise AnomalyServiceError("at least 20 events are required for training")
    t0 = time.perf_counter()
    feats = extract_features(events_to_frame(events))
    det = AnomalyDetector(config).fit(feats)
    elapsed = time.perf_counter() - t0
    version = _next_version(db, name)
    path = get_settings().model_dir / f"{name}-{version}.joblib"
    sha = det.save(path)
    if activate:
        for m in db.scalars(select(ModelVersion).where(ModelVersion.is_active.is_(True))):
            m.is_active = False
    mv = ModelVersion(
        name=name, version=version, algorithm="isolation_forest", params=config.as_dict(),
        feature_names=det.feature_names, training_dataset_ids=list(dataset_ids), n_training_samples=len(events),
        threshold=det.threshold, artifact_path=path.name, artifact_sha256=sha, is_active=activate,
        training_seconds=round(elapsed, 3), created_by=user_id,
    )
    db.add(mv)
    db.commit()
    logger.info("trained %s %s on %d events in %.2fs", name, version, len(events), elapsed)
    return mv


def load_detector(mv: ModelVersion) -> AnomalyDetector:
    return AnomalyDetector.load(get_settings().model_dir / mv.artifact_path, mv.artifact_sha256)


def detect(db: Session, dataset_id: int, model: ModelVersion, *, explain: bool = True) -> dict:
    ds = db.get(Dataset, dataset_id)
    if ds is None:
        raise AnomalyServiceError("dataset not found")
    events = _events(db, [dataset_id])
    if not events:
        raise AnomalyServiceError("dataset has no events")
    det = load_detector(model)
    feats = extract_features(events_to_frame(events))
    res = det.score(feats)
    sev = {e.id: e.severity for e in events}
    order = sorted(range(len(res.event_ids)), key=lambda i: -res.raw[i])
    top = order[:MAX_EXPLAINED] if explain else []
    explained = dict(zip(top, det.explain_many(feats.iloc[top]), strict=True)) if top else {}
    now = datetime.now(UTC)
    numeric = set(det.numeric)
    # Plain rows from one to_dict pass: per-event .loc lookups and ORM objects dominated the runtime.
    feature_rows = feats[det.feature_names].to_dict("records")
    rows = []
    n_anom = 0
    for i, eid in enumerate(res.event_ids):
        norm, is_a = float(res.normalized[i]), bool(res.is_anomaly[i])
        n_anom += is_a
        contribs = explained.get(i, [])
        row = feature_rows[i]
        rows.append({
            "event_id": eid, "model_version_id": model.id, "score": round(norm, 6), "raw_score": float(res.raw[i]),
            "is_anomaly": is_a, "risk_level": risk_level(norm, is_a, sev[eid]),
            "features": {k: (round(float(v), 4) if k in numeric else str(v)) for k, v in row.items()},
            "feature_contributions": contribs, "explanation": explanation_text(contribs, is_a) if contribs else
            ("Flagged as anomalous." if is_a else "Within the learned normal range."), "detected_at": now,
        })
    # Delete and insert only once the rows are ready so SQLite's write lock is held briefly.
    # A subquery, not a list of ids: large datasets exceed SQLite's limit on bound parameters.
    dataset_events = select(SecurityEvent.id).where(SecurityEvent.dataset_id == dataset_id)
    db.execute(delete(Anomaly).where(Anomaly.model_version_id == model.id, Anomaly.event_id.in_(dataset_events)))
    for start in range(0, len(rows), 2000):
        db.execute(Anomaly.__table__.insert(), rows[start : start + 2000])
    db.commit()
    result = {"dataset_id": dataset_id, "model_version_id": model.id, "n_events": len(events), "n_anomalies": n_anom,
              "threshold": model.threshold}
    if ds.has_ground_truth:
        ev = evaluate(db, model, dataset_id)
        result["evaluation_id"] = ev.id
    return result


def evaluate(db: Session, model: ModelVersion, dataset_id: int) -> ModelEvaluation:
    pairs = db.execute(
        select(SecurityEvent.gt_malicious, Anomaly.is_anomaly, Anomaly.score)
        .join(Anomaly, Anomaly.event_id == SecurityEvent.id)
        .where(SecurityEvent.dataset_id == dataset_id, Anomaly.model_version_id == model.id,
               SecurityEvent.gt_malicious.is_not(None))
    ).all()
    if not pairs:
        raise AnomalyServiceError("dataset has no labelled events scored by this model")
    m = classification_metrics([p[0] for p in pairs], [p[1] for p in pairs], [p[2] for p in pairs])
    ev = ModelEvaluation(
        model_version_id=model.id, dataset_id=dataset_id, precision=m["precision"], recall=m["recall"], f1=m["f1"],
        roc_auc=m["roc_auc"], pr_auc=m["pr_auc"], false_positive_rate=m["false_positive_rate"],
        confusion_matrix=m["confusion_matrix"], n_samples=m["n_samples"], n_positive=m["n_positive"],
        notes="Computed from dataset ground-truth labels (gt_malicious). Labels are not used for training.",
    )
    db.add(ev)
    db.commit()
    return ev


def compare_configs(db: Session, train_ids: list[int], eval_dataset_id: int, configs: list[DetectorConfig],
                    user_id: int | None = None) -> list[dict]:
    ds = db.get(Dataset, eval_dataset_id)
    if ds is None or not ds.has_ground_truth:
        raise AnomalyServiceError("evaluation dataset must exist and carry ground-truth labels")
    out = []
    active = db.scalar(select(ModelVersion).where(ModelVersion.is_active.is_(True)))
    for cfg in configs:
        mv = train(db, train_ids, cfg, name=f"iforest-{cfg.feature_set}", user_id=user_id, activate=False)
        detect(db, eval_dataset_id, mv, explain=False)
        ev = db.scalar(select(ModelEvaluation).where(ModelEvaluation.model_version_id == mv.id)
                       .order_by(ModelEvaluation.id.desc()))
        out.append({"model_version_id": mv.id, "name": mv.name, "version": mv.version, "params": mv.params,
                    "evaluation": serialize_evaluation(ev) if ev else None})
    if active:  # comparisons never change the active model
        active.is_active = True
        db.commit()
    return out


def serialize_model(mv: ModelVersion) -> dict:
    return {"id": mv.id, "name": mv.name, "version": mv.version, "algorithm": mv.algorithm, "params": mv.params,
            "feature_names": mv.feature_names, "training_dataset_ids": mv.training_dataset_ids,
            "n_training_samples": mv.n_training_samples, "threshold": mv.threshold, "is_active": mv.is_active,
            "training_seconds": mv.training_seconds, "artifact_sha256": mv.artifact_sha256,
            "created_at": mv.created_at.isoformat()}


def serialize_evaluation(ev: ModelEvaluation) -> dict:
    return {"id": ev.id, "model_version_id": ev.model_version_id, "dataset_id": ev.dataset_id,
            **accuracy_from_confusion(ev.confusion_matrix or {}),
            "precision": ev.precision, "recall": ev.recall, "f1": ev.f1, "roc_auc": ev.roc_auc, "pr_auc": ev.pr_auc,
            "false_positive_rate": ev.false_positive_rate, "confusion_matrix": ev.confusion_matrix,
            "n_samples": ev.n_samples, "n_positive": ev.n_positive, "notes": ev.notes,
            "created_at": ev.created_at.isoformat()}
