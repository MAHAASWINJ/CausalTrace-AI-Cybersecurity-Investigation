from __future__ import annotations

from collections import Counter, defaultdict

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.deps import require_viewer
from app.models import (
    Anomaly,
    Dataset,
    EvidenceRelationship,
    Hypothesis,
    Investigation,
    InvestigationEvent,
    SecurityEvent,
    User,
)
from app.services.evidence_service import active_model

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/summary")
def summary(dataset_id: int | None = None, _: User = Depends(require_viewer), db: Session = Depends(get_db)) -> dict:
    ev_filter = [SecurityEvent.dataset_id == dataset_id] if dataset_id else []
    total_events = db.scalar(select(func.count()).select_from(SecurityEvent).where(*ev_filter)) or 0
    model = active_model(db)
    n_anom = critical = 0
    risk: dict[str, int] = {}
    top_ips: list[dict] = []
    trend_anom: dict[str, int] = {}
    if model:
        base = (select(Anomaly, SecurityEvent).join(SecurityEvent, SecurityEvent.id == Anomaly.event_id)
                .where(Anomaly.model_version_id == model.id, Anomaly.is_anomaly.is_(True), *ev_filter))
        rows = db.execute(base).all()
        n_anom = len(rows)
        risk = dict(Counter(a.risk_level for a, _ in rows))
        critical = risk.get("critical", 0)
        ips: dict[str, dict] = defaultdict(lambda: {"count": 0, "max_score": 0.0})
        for a, e in rows:
            if e.src_ip:
                ips[e.src_ip]["count"] += 1
                ips[e.src_ip]["max_score"] = max(ips[e.src_ip]["max_score"], a.score)
            if e.timestamp:
                k = e.timestamp.strftime("%Y-%m-%d %H:00")
                trend_anom[k] = trend_anom.get(k, 0) + 1
        top_ips = sorted(({"ip": k, **v} for k, v in ips.items()), key=lambda x: (-x["count"], -x["max_score"]))[:8]
    # hourly event trend
    trend: dict[str, int] = defaultdict(int)
    for (ts,) in db.execute(select(SecurityEvent.timestamp).where(*ev_filter, SecurityEvent.timestamp.is_not(None))):
        trend[ts.strftime("%Y-%m-%d %H:00")] += 1
    trend_series = [{"hour": h, "events": trend[h], "anomalies": trend_anom.get(h, 0)} for h in sorted(trend)]
    by_type = dict(db.execute(select(SecurityEvent.event_type, func.count()).where(*ev_filter)
                              .group_by(SecurityEvent.event_type)).all())
    by_sev = dict(db.execute(select(SecurityEvent.severity, func.count()).where(*ev_filter)
                             .group_by(SecurityEvent.severity)).all())
    active = db.scalar(select(func.count()).select_from(Investigation)
                       .where(Investigation.status.in_(["open", "in_progress"]))) or 0
    recent = list(db.scalars(select(Investigation).order_by(Investigation.updated_at.desc()).limit(6)))
    counts = dict(db.execute(select(InvestigationEvent.investigation_id, func.count())
                             .group_by(InvestigationEvent.investigation_id)).all())
    top_hyps = list(db.scalars(select(Hypothesis).where(Hypothesis.rank == 1)))
    conf_bins = Counter(min(9, int(h.confidence * 10)) for h in db.scalars(select(Hypothesis)))
    n_corr = db.scalar(select(func.count()).select_from(EvidenceRelationship)
                       .where(EvidenceRelationship.relation_type == "correlated_with")) or 0
    levels = dict(db.execute(select(EvidenceRelationship.causal_level, func.count())
                             .where(EvidenceRelationship.relation_type == "correlated_with")
                             .group_by(EvidenceRelationship.causal_level)).all())
    critical_incidents = sum(1 for h in top_hyps if not h.is_benign_explanation and h.confidence >= 0.8)
    return {
        "totals": {"events": total_events, "anomalies": n_anom, "critical_alerts": critical,
                   "active_investigations": active, "critical_incidents": critical_incidents,
                   "evidence_correlations": n_corr,
                   "datasets": db.scalar(select(func.count()).select_from(Dataset)) or 0},
        "model": {"id": model.id, "name": model.name, "version": model.version} if model else None,
        "risk_distribution": risk,
        "event_types": by_type,
        "severity_distribution": by_sev,
        "trend": trend_series,
        "suspicious_ips": top_ips,
        "correlation_levels": levels,
        "confidence_distribution": [{"bin": f"{i / 10:.1f}–{(i + 1) / 10:.1f}", "count": conf_bins.get(i, 0)}
                                    for i in range(10)],
        "threat_distribution": dict(Counter(h.template_key for h in top_hyps)),
        "recent_investigations": [{"id": i.id, "title": i.title, "status": i.status, "priority": i.priority,
                                   "n_events": counts.get(i.id, 0), "updated_at": i.updated_at.isoformat(),
                                   "top_hypothesis": (i.summary or {}).get("top_hypothesis")} for i in recent],
    }
