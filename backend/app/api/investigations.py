"""Investigations, temporal evidence graph, hypotheses and the counterfactual lab."""
from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.core.database import get_db, session_scope
from app.core.deps import require_analyst, require_viewer
from app.engine import counterfactual as cf
from app.models import (
    AnalysisJob,
    CounterfactualExperiment,
    EvidenceReliability,
    Hypothesis,
    Investigation,
    InvestigationEvent,
    User,
)
from app.schemas import (
    AddEventsRequest,
    DiscriminateRequest,
    ExclusionRequest,
    ExpandRequest,
    HypothesisReview,
    InvestigationCreate,
    InvestigationUpdate,
    ReconstructRequest,
    TimestampRequest,
)
from app.services import investigation_service as svc
from app.services.audit_service import audit

router = APIRouter(prefix="/investigations", tags=["investigations"])


def _get(db: Session, inv_id: int) -> Investigation:
    inv = db.get(Investigation, inv_id)
    if inv is None:
        raise HTTPException(404, "Investigation not found")
    return inv


def _count(db: Session, inv_id: int) -> int:
    return db.scalar(select(func.count()).select_from(InvestigationEvent)
                     .where(InvestigationEvent.investigation_id == inv_id)) or 0


@router.post("", status_code=status.HTTP_201_CREATED)
def create(body: InvestigationCreate, request: Request, user: User = Depends(require_analyst),
           db: Session = Depends(get_db)) -> dict:
    inv = Investigation(title=body.title.strip(), description=body.description, priority=body.priority,
                        created_by=user.id, assigned_to=user.id)
    db.add(inv)
    db.commit()
    if body.event_ids:
        try:
            svc.add_events(db, inv, body.event_ids, user_id=user.id, reason="seed")
        except svc.InvestigationError as exc:
            db.delete(inv)
            db.commit()
            raise HTTPException(422, str(exc)) from None
    audit(db, "investigation.create", user_id=user.id, request=request, resource_type="investigation",
          resource_id=inv.id, details={"n_events": len(body.event_ids)})
    return svc.serialize_investigation(inv, _count(db, inv.id))


@router.get("")
def list_investigations(status_: str | None = Query(default=None, alias="status", max_length=16),
                        _: User = Depends(require_viewer),
                        db: Session = Depends(get_db)) -> list[dict]:
    stmt = select(Investigation).order_by(Investigation.updated_at.desc())
    if status_:
        stmt = stmt.where(Investigation.status == status_)
    counts = dict(db.execute(select(InvestigationEvent.investigation_id, func.count())
                             .group_by(InvestigationEvent.investigation_id)).all())
    return [svc.serialize_investigation(i, counts.get(i.id, 0)) for i in db.scalars(stmt.limit(500))]


@router.get("/{inv_id}")
def get_investigation(inv_id: int, _: User = Depends(require_viewer), db: Session = Depends(get_db)) -> dict:
    inv = _get(db, inv_id)
    return svc.serialize_investigation(inv, _count(db, inv.id))


@router.patch("/{inv_id}")
def update(inv_id: int, body: InvestigationUpdate, request: Request, user: User = Depends(require_analyst),
           db: Session = Depends(get_db)) -> dict:
    inv = _get(db, inv_id)
    for k, v in body.model_dump(exclude_unset=True).items():
        setattr(inv, k, v)
    db.commit()
    audit(db, "investigation.update", user_id=user.id, request=request, resource_type="investigation",
          resource_id=inv.id, details={"fields": sorted(body.model_dump(exclude_unset=True))})
    return svc.serialize_investigation(inv, _count(db, inv.id))


@router.delete("/{inv_id}", status_code=204)
def delete(inv_id: int, request: Request, user: User = Depends(require_analyst), db: Session = Depends(get_db)) -> None:
    inv = _get(db, inv_id)
    if inv.created_by != user.id and user.role_name != "admin":
        raise HTTPException(403, "Only the creator or an administrator can delete an investigation")
    db.delete(inv)
    db.commit()
    audit(db, "investigation.delete", user_id=user.id, request=request, resource_type="investigation", resource_id=inv_id)


@router.get("/{inv_id}/events")
def events(inv_id: int, _: User = Depends(require_viewer), db: Session = Depends(get_db)) -> list[dict]:
    return svc.timeline(db, _get(db, inv_id))


@router.post("/{inv_id}/events")
def add_events(inv_id: int, body: AddEventsRequest, request: Request, user: User = Depends(require_analyst),
               db: Session = Depends(get_db)) -> dict:
    inv = _get(db, inv_id)
    try:
        n = svc.add_events(db, inv, body.event_ids, user_id=user.id, reason=body.reason)
    except svc.InvestigationError as exc:
        raise HTTPException(422, str(exc)) from None
    audit(db, "investigation.add_events", user_id=user.id, request=request, resource_type="investigation",
          resource_id=inv.id, details={"added": n})
    return {"added": n, "n_events": _count(db, inv.id)}


@router.delete("/{inv_id}/events/{event_id}", status_code=204)
def remove_event(inv_id: int, event_id: int, user: User = Depends(require_analyst), db: Session = Depends(get_db)) -> None:
    _get(db, inv_id)
    row = db.scalar(select(InvestigationEvent).where(InvestigationEvent.investigation_id == inv_id,
                                                     InvestigationEvent.event_id == event_id))
    if not row:
        raise HTTPException(404, "Event is not part of this investigation")
    db.delete(row)
    db.commit()


@router.post("/{inv_id}/expand")
def expand(inv_id: int, body: ExpandRequest, request: Request, user: User = Depends(require_analyst),
           db: Session = Depends(get_db)) -> dict:
    inv = _get(db, inv_id)
    try:
        suggestions = svc.suggest_related(db, inv, hops=body.hops, threshold=body.threshold, limit=body.limit)
    except svc.InvestigationError as exc:
        raise HTTPException(422, str(exc)) from None
    added = 0
    if body.apply and suggestions:
        added = svc.add_events(db, inv, [s["event"]["id"] for s in suggestions], user_id=user.id, reason="expansion",
                               relevance={s["event"]["id"]: s["score"] for s in suggestions})
        audit(db, "investigation.expand", user_id=user.id, request=request, resource_type="investigation",
              resource_id=inv.id, details={"added": added})
    return {"suggestions": suggestions, "added": added}


def _reconstruct_job(job_id: int, inv_id: int) -> None:
    with session_scope() as db:
        job = db.get(AnalysisJob, job_id)
        job.status, job.started_at = "running", datetime.now(UTC)
        db.commit()
        try:
            job.result = svc.reconstruct_investigation(db, db.get(Investigation, inv_id))
            job.status = "completed"
        except Exception as exc:
            db.rollback()
            job = db.get(AnalysisJob, job_id)
            job.status, job.error = "failed", str(exc)[:2000]
        job.finished_at = datetime.now(UTC)


@router.post("/{inv_id}/reconstruct")
def reconstruct(inv_id: int, request: Request, background: BackgroundTasks, body: ReconstructRequest | None = None,
                user: User = Depends(require_analyst), db: Session = Depends(get_db)) -> dict:
    inv = _get(db, inv_id)
    audit(db, "investigation.reconstruct", user_id=user.id, request=request, resource_type="investigation",
          resource_id=inv.id)
    if body and body.background:
        job = AnalysisJob(job_type="reconstruction", params={"investigation_id": inv.id}, created_by=user.id)
        db.add(job)
        db.commit()
        background.add_task(_reconstruct_job, job.id, inv.id)
        return {"job_id": job.id, "status": "queued"}
    try:
        return svc.reconstruct_investigation(db, inv)
    except svc.InvestigationError as exc:
        raise HTTPException(422, str(exc)) from None


@router.get("/{inv_id}/graph")
def graph(inv_id: int, include_correlations: bool = True, _: User = Depends(require_viewer),
          db: Session = Depends(get_db)) -> dict:
    return svc.graph_payload(db, _get(db, inv_id), include_correlations)


@router.get("/{inv_id}/timeline")
def timeline(inv_id: int, _: User = Depends(require_viewer), db: Session = Depends(get_db)) -> list[dict]:
    return svc.timeline(db, _get(db, inv_id))


@router.get("/{inv_id}/reliability")
def reliability(inv_id: int, _: User = Depends(require_viewer), db: Session = Depends(get_db)) -> list[dict]:
    _get(db, inv_id)
    rows = db.scalars(select(EvidenceReliability).where(EvidenceReliability.investigation_id == inv_id)
                      .order_by(EvidenceReliability.overall))
    return [{"event_id": r.event_id, "overall": r.overall, "formula_version": r.formula_version,
             "components": {"source": r.source_reliability, "timestamp": r.timestamp_quality,
                            "completeness": r.completeness, "entity_match": r.entity_match,
                            "consistency": r.consistency, "corroboration": r.corroboration,
                            "duplicate_factor": r.duplicate_factor, "contradiction_penalty": r.contradiction_penalty},
             "contradictions": r.contradictions, "corroborating_event_ids": r.corroborating_event_ids,
             "transformations": r.transformations} for r in rows]


@router.get("/{inv_id}/hypotheses")
def hypotheses(inv_id: int, _: User = Depends(require_viewer), db: Session = Depends(get_db)) -> list[dict]:
    _get(db, inv_id)
    rows = db.scalars(select(Hypothesis).options(selectinload(Hypothesis.evidence))
                      .where(Hypothesis.investigation_id == inv_id).order_by(Hypothesis.rank))
    return [svc.serialize_hypothesis(h) for h in rows]


@router.patch("/{inv_id}/hypotheses/{hyp_id}")
def review_hypothesis(inv_id: int, hyp_id: int, body: HypothesisReview, request: Request,
                      user: User = Depends(require_analyst), db: Session = Depends(get_db)) -> dict:
    h = db.get(Hypothesis, hyp_id)
    if not h or h.investigation_id != inv_id:
        raise HTTPException(404, "Hypothesis not found")
    h.status, h.analyst_note = body.status, body.note
    db.commit()
    audit(db, "hypothesis.review", user_id=user.id, request=request, resource_type="hypothesis", resource_id=h.id,
          details={"status": body.status})
    return svc.serialize_hypothesis(h)


# --- counterfactual lab -----------------------------------------------------
def _context(db: Session, inv: Investigation):
    if not inv.last_reconstructed_at:
        raise HTTPException(409, "Run reconstruction before counterfactual analysis")
    try:
        ctx, rec = svc.analysis_context(db, inv)
    except svc.InvestigationError as exc:
        raise HTTPException(422, str(exc)) from None
    return ctx, rec.hypotheses


def _store(db: Session, inv: Investigation, user: User, kind: str, params: dict, baseline, result: dict) -> dict:
    exp = CounterfactualExperiment(investigation_id=inv.id, experiment_type=kind, parameters=params,
                                   baseline={"hypotheses": cf._summary(baseline)}, result=result,
                                   summary=result.get("summary", ""), created_by=user.id)
    db.add(exp)
    db.commit()
    return {"id": exp.id, "experiment_type": kind, "created_at": exp.created_at.isoformat(), **result}


@router.post("/{inv_id}/counterfactual/exclusion")
def cf_exclusion(inv_id: int, body: ExclusionRequest, request: Request, user: User = Depends(require_analyst),
                 db: Session = Depends(get_db)) -> dict:
    inv = _get(db, inv_id)
    if not body.event_ids and not body.entities:
        raise HTTPException(422, "Provide event_ids and/or entities to exclude")
    ctx, base = _context(db, inv)
    res = cf.exclusion(ctx, base, event_ids=body.event_ids, entities=body.entities)
    audit(db, "counterfactual.exclusion", user_id=user.id, request=request, resource_type="investigation", resource_id=inv_id)
    return _store(db, inv, user, "exclusion", body.model_dump(), base, res)


@router.post("/{inv_id}/counterfactual/importance")
def cf_importance(inv_id: int, request: Request, user: User = Depends(require_analyst), db: Session = Depends(get_db)) -> dict:
    inv = _get(db, inv_id)
    ctx, base = _context(db, inv)
    res = cf.evidence_importance(ctx, base)
    audit(db, "counterfactual.importance", user_id=user.id, request=request, resource_type="investigation", resource_id=inv_id)
    return _store(db, inv, user, "evidence_importance", {}, base, res)


@router.post("/{inv_id}/counterfactual/timestamps")
def cf_timestamps(inv_id: int, body: TimestampRequest, request: Request, user: User = Depends(require_analyst),
                  db: Session = Depends(get_db)) -> dict:
    inv = _get(db, inv_id)
    ctx, base = _context(db, inv)
    res = cf.timestamp_sensitivity(ctx, base, event_ids=body.event_ids or None, jitter_seconds=body.jitter_seconds,
                                   samples=body.samples)
    audit(db, "counterfactual.timestamps", user_id=user.id, request=request, resource_type="investigation", resource_id=inv_id)
    return _store(db, inv, user, "timestamp_sensitivity", body.model_dump(), base, res)


@router.post("/{inv_id}/counterfactual/discriminate")
def cf_discriminate(inv_id: int, body: DiscriminateRequest, request: Request, user: User = Depends(require_analyst),
                    db: Session = Depends(get_db)) -> dict:
    inv = _get(db, inv_id)
    ctx, base = _context(db, inv)
    res = cf.discriminating_observation(ctx, base, body.h1, body.h2)
    audit(db, "counterfactual.discriminate", user_id=user.id, request=request, resource_type="investigation", resource_id=inv_id)
    return _store(db, inv, user, "discriminating_observation", body.model_dump(), base, res)


@router.get("/{inv_id}/counterfactual")
def cf_list(inv_id: int, _: User = Depends(require_viewer), db: Session = Depends(get_db)) -> list[dict]:
    _get(db, inv_id)
    rows = db.scalars(select(CounterfactualExperiment).where(CounterfactualExperiment.investigation_id == inv_id)
                      .order_by(CounterfactualExperiment.id.desc()).limit(50))
    return [{"id": r.id, "experiment_type": r.experiment_type, "is_simulated": r.is_simulated, "parameters": r.parameters,
             "summary": r.summary, "result": r.result, "created_at": r.created_at.isoformat()} for r in rows]
