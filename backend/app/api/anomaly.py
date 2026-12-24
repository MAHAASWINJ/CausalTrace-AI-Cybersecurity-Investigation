from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from app.core.database import get_db, session_scope
from app.core.deps import require_analyst, require_viewer
from app.ml.anomaly_detector import DetectorConfig, ModelIntegrityError
from app.models import AnalysisJob, Anomaly, ModelEvaluation, ModelVersion, SecurityEvent, User
from app.schemas import CompareRequest, DetectRequest, TrainRequest
from app.services import anomaly_service as svc
from app.services.audit_service import audit
from app.services.evidence_service import active_model, serialize_event

router = APIRouter(prefix="/anomaly", tags=["anomaly detection"])


def _cfg(p) -> DetectorConfig:
    return DetectorConfig(n_estimators=p.n_estimators, contamination=p.contamination, feature_set=p.feature_set,
                          random_state=p.random_state)


@router.post("/train")
def train(body: TrainRequest, request: Request, user: User = Depends(require_analyst), db: Session = Depends(get_db)) -> dict:
    try:
        mv = svc.train(db, body.dataset_ids, _cfg(body.params), user_id=user.id, activate=body.activate)
    except (svc.AnomalyServiceError, ValueError) as exc:
        raise HTTPException(422, str(exc)) from None
    audit(db, "model.train", user_id=user.id, request=request, resource_type="model_version", resource_id=mv.id,
          details={"datasets": body.dataset_ids, "params": mv.params})
    return svc.serialize_model(mv)


def _run_detect_job(job_id: int, dataset_id: int, model_id: int) -> None:
    with session_scope() as db:
        job = db.get(AnalysisJob, job_id)
        job.status, job.started_at = "running", datetime.now(UTC)
        db.commit()
        try:
            job.result = svc.detect(db, dataset_id, db.get(ModelVersion, model_id))
            job.status = "completed"
        except Exception as exc:  # recorded on the job for the client
            db.rollback()
            job = db.get(AnalysisJob, job_id)
            job.status, job.error = "failed", str(exc)[:2000]
        job.finished_at = datetime.now(UTC)


@router.post("/detect")
def detect(body: DetectRequest, request: Request, background: BackgroundTasks, user: User = Depends(require_analyst),
           db: Session = Depends(get_db)) -> dict:
    model = db.get(ModelVersion, body.model_version_id) if body.model_version_id else active_model(db)
    if model is None:
        raise HTTPException(409, "No trained model available; train a model first")
    audit(db, "model.detect", user_id=user.id, request=request, resource_type="dataset", resource_id=body.dataset_id,
          details={"model_version_id": model.id, "background": body.background})
    if body.background:
        job = AnalysisJob(job_type="anomaly_detection", params={"dataset_id": body.dataset_id, "model_version_id": model.id},
                          created_by=user.id)
        db.add(job)
        db.commit()
        background.add_task(_run_detect_job, job.id, body.dataset_id, model.id)
        return {"job_id": job.id, "status": "queued"}
    try:
        return svc.detect(db, body.dataset_id, model)
    except svc.AnomalyServiceError as exc:
        raise HTTPException(422, str(exc)) from None
    except ModelIntegrityError as exc:
        raise HTTPException(500, str(exc)) from None


@router.post("/compare")
def compare(body: CompareRequest, request: Request, user: User = Depends(require_analyst),
            db: Session = Depends(get_db)) -> list[dict]:
    try:
        out = svc.compare_configs(db, body.train_dataset_ids, body.eval_dataset_id, [_cfg(c) for c in body.configs],
                                  user_id=user.id)
    except (svc.AnomalyServiceError, ValueError) as exc:
        raise HTTPException(422, str(exc)) from None
    audit(db, "model.compare", user_id=user.id, request=request, details={"n_configs": len(body.configs)})
    return out


@router.get("/results")
def results(dataset_id: int | None = None, model_version_id: int | None = None, only_anomalies: bool = True,
            risk_level: list[str] | None = Query(default=None), page: int = Query(1, ge=1),
            page_size: int = Query(50, ge=1, le=500), _: User = Depends(require_viewer),
            db: Session = Depends(get_db)) -> dict:
    model = db.get(ModelVersion, model_version_id) if model_version_id else active_model(db)
    if model is None:
        return {"items": [], "total": 0, "page": page, "page_size": page_size, "model": None}
    stmt = select(Anomaly, SecurityEvent).join(SecurityEvent, SecurityEvent.id == Anomaly.event_id).where(
        Anomaly.model_version_id == model.id)
    if dataset_id:
        stmt = stmt.where(SecurityEvent.dataset_id == dataset_id)
    if only_anomalies:
        stmt = stmt.where(Anomaly.is_anomaly.is_(True))
    if risk_level:
        stmt = stmt.where(Anomaly.risk_level.in_(risk_level))
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.execute(stmt.order_by(desc(Anomaly.score)).offset((page - 1) * page_size).limit(page_size)).all()
    items = []
    for a, e in rows:
        d = serialize_event(e, a)
        d.update({"anomaly_id": a.id, "explanation": a.explanation, "contributions": a.feature_contributions,
                  "features": a.features, "detected_at": a.detected_at.isoformat()})
        items.append(d)
    return {"items": items, "total": total, "page": page, "page_size": page_size, "model": svc.serialize_model(model)}


@router.get("/summary")
def summary(dataset_id: int | None = None, _: User = Depends(require_viewer), db: Session = Depends(get_db)) -> dict:
    model = active_model(db)
    if model is None:
        return {"model": None, "risk_levels": {}, "histogram": [], "n_scored": 0, "n_anomalies": 0}
    base = select(Anomaly).join(SecurityEvent, SecurityEvent.id == Anomaly.event_id).where(Anomaly.model_version_id == model.id)
    if dataset_id:
        base = base.where(SecurityEvent.dataset_id == dataset_id)
    sub = base.subquery()
    risk = dict(db.execute(select(sub.c.risk_level, func.count()).where(sub.c.is_anomaly.is_(True))
                           .group_by(sub.c.risk_level)).all())
    scores = [s for (s,) in db.execute(select(sub.c.score))]
    hist = [0] * 20
    for s in scores:
        hist[min(19, int(s * 20))] += 1
    return {"model": svc.serialize_model(model), "risk_levels": risk,
            "histogram": [{"bin": round(i / 20, 2), "count": c} for i, c in enumerate(hist)],
            "n_scored": len(scores), "n_anomalies": sum(risk.values())}


@router.get("/models")
def models(_: User = Depends(require_viewer), db: Session = Depends(get_db)) -> list[dict]:
    return [svc.serialize_model(m) for m in db.scalars(select(ModelVersion).order_by(ModelVersion.id.desc()))]


@router.post("/models/{model_id}/activate")
def activate(model_id: int, request: Request, user: User = Depends(require_analyst), db: Session = Depends(get_db)) -> dict:
    m = db.get(ModelVersion, model_id)
    if not m:
        raise HTTPException(404, "Model not found")
    for other in db.scalars(select(ModelVersion).where(ModelVersion.is_active.is_(True))):
        other.is_active = False
    m.is_active = True
    db.commit()
    audit(db, "model.activate", user_id=user.id, request=request, resource_type="model_version", resource_id=m.id)
    return svc.serialize_model(m)


@router.get("/evaluations")
def evaluations(model_version_id: int | None = None, _: User = Depends(require_viewer), db: Session = Depends(get_db)) -> list[dict]:
    stmt = select(ModelEvaluation).order_by(ModelEvaluation.id.desc())
    if model_version_id:
        stmt = stmt.where(ModelEvaluation.model_version_id == model_version_id)
    return [svc.serialize_evaluation(e) for e in db.scalars(stmt.limit(100))]


@router.post("/models/{model_id}/evaluate")
def evaluate(model_id: int, dataset_id: int, user: User = Depends(require_analyst), db: Session = Depends(get_db)) -> dict:
    m = db.get(ModelVersion, model_id)
    if not m:
        raise HTTPException(404, "Model not found")
    try:
        return svc.serialize_evaluation(svc.evaluate(db, m, dataset_id))
    except svc.AnomalyServiceError as exc:
        raise HTTPException(422, str(exc)) from None


@router.get("/jobs/{job_id}")
def job(job_id: int, _: User = Depends(require_viewer), db: Session = Depends(get_db)) -> dict:
    j = db.get(AnalysisJob, job_id)
    if not j:
        raise HTTPException(404, "Job not found")
    return {"id": j.id, "job_type": j.job_type, "status": j.status, "params": j.params, "result": j.result,
            "error": j.error, "created_at": j.created_at.isoformat(),
            "finished_at": j.finished_at.isoformat() if j.finished_at else None}
