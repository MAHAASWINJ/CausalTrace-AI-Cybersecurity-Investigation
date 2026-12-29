"""Investigation workflow: evidence selection, expansion, reconstruction and persistence.

Reconstruction results are persisted with provenance: every relationship and
hypothesis references the security_events rows it was derived from, and every
reliability score stores its component breakdown and transformation log.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.engine.graph import GraphConfig, expand_related
from app.engine.hypotheses import AnalysisContext
from app.engine.pipeline import Reconstruction, ReconstructionConfig, reconstruct
from app.engine.profiles import build_profile
from app.engine.reliability import compute_reliability
from app.engine.types import Evidence
from app.models import (
    EvidenceNode,
    EvidenceRelationship,
    EvidenceReliability,
    Hypothesis,
    HypothesisEvidence,
    Investigation,
    InvestigationEvent,
    SecurityEvent,
)
from app.services.evidence_service import anomaly_map, entity_confidence, load_evidence, serialize_event

logger = logging.getLogger("causaltrace.investigation")
MAX_HISTORY = 100_000
MAX_ITEMS = 1500


class InvestigationError(ValueError):
    pass


def investigation_events(db: Session, inv: Investigation) -> list[SecurityEvent]:
    return list(db.scalars(
        select(SecurityEvent).join(InvestigationEvent, InvestigationEvent.event_id == SecurityEvent.id)
        .where(InvestigationEvent.investigation_id == inv.id).order_by(SecurityEvent.timestamp, SecurityEvent.id)
    ))


def history_events(db: Session, items: list[SecurityEvent]) -> list[SecurityEvent]:
    ds_ids = sorted({e.dataset_id for e in items})
    if not ds_ids:
        return []
    return list(db.scalars(select(SecurityEvent).where(SecurityEvent.dataset_id.in_(ds_ids))
                           .order_by(SecurityEvent.timestamp, SecurityEvent.id).limit(MAX_HISTORY)))


def add_events(db: Session, inv: Investigation, event_ids: list[int], *, user_id: int | None, reason: str = "manual",
               relevance: dict[int, float] | None = None) -> int:
    existing = set(db.scalars(select(InvestigationEvent.event_id).where(InvestigationEvent.investigation_id == inv.id)))
    wanted = [i for i in dict.fromkeys(event_ids) if i not in existing]
    if len(existing) + len(wanted) > MAX_ITEMS:
        raise InvestigationError(f"an investigation can hold at most {MAX_ITEMS} events")
    found = set(db.scalars(select(SecurityEvent.id).where(SecurityEvent.id.in_(wanted)))) if wanted else set()
    missing = [i for i in wanted if i not in found]
    if missing:
        raise InvestigationError(f"unknown event ids: {missing[:10]}")
    now = datetime.now(UTC)
    for eid in wanted:
        db.add(InvestigationEvent(investigation_id=inv.id, event_id=eid, added_by=user_id, reason=reason,
                                  relevance=(relevance or {}).get(eid), added_at=now))
    if wanted and inv.status == "open":
        inv.status = "in_progress"
    db.commit()
    return len(wanted)


def suggest_related(db: Session, inv: Investigation, *, hops: int = 2, threshold: float | None = None,
                    limit: int = 200) -> list[dict[str, Any]]:
    items = investigation_events(db, inv)
    if not items:
        raise InvestigationError("add at least one event before expanding")
    hist = history_events(db, items)
    hist_ev = load_evidence(db, hist)
    item_ids = {e.id for e in items}
    seeds = [e for e in hist_ev if e.id in item_ids]
    profile = build_profile(hist_ev)
    rel = compute_reliability(hist_ev, context=hist_ev, profile=profile)
    cfg = ReconstructionConfig.from_dict(inv.config).graph
    added = expand_related(seeds, hist_ev, rel, config=cfg, hops=hops, threshold=threshold, max_events=len(seeds) + limit)
    by_id = {e.id: e for e in hist}
    amap = anomaly_map(db, list(added))
    out = []
    for eid, info in sorted(added.items(), key=lambda kv: -kv[1]["score"])[:limit]:
        out.append({"event": serialize_event(by_id[eid], amap.get(eid)), "score": info["score"], "via_event": info["via"],
                    "shared_entities": info["shared"]})
    return out


@dataclass
class LoadedContext:
    rec: Reconstruction
    events: list[SecurityEvent]


def run_pipeline(db: Session, inv: Investigation) -> LoadedContext:
    items = investigation_events(db, inv)
    if not items:
        raise InvestigationError("the investigation has no events")
    hist = history_events(db, items)
    hist_ev = load_evidence(db, hist)
    ids = {e.id for e in items}
    item_ev = [e for e in hist_ev if e.id in ids]
    transformations = {e.id: list((e.raw or {}).get("transformations", [])) for e in items}
    rec = reconstruct(item_ev, hist_ev, config=ReconstructionConfig.from_dict(inv.config),
                      entity_confidence=entity_confidence(db, list(ids)), transformations=transformations)
    return LoadedContext(rec, items)


def analysis_context(db: Session, inv: Investigation) -> tuple[AnalysisContext, Reconstruction]:
    lc = run_pipeline(db, inv)
    return lc.rec.context(), lc.rec


def reconstruct_investigation(db: Session, inv: Investigation) -> dict[str, Any]:
    lc = run_pipeline(db, inv)
    rec = lc.rec
    # preserve analyst decisions across re-runs
    previous = {(h.template_key, (h.score_components or {}).get("anchor", "")): (h.status, h.analyst_note)
                for h in db.scalars(select(Hypothesis).where(Hypothesis.investigation_id == inv.id))}
    for model in (HypothesisEvidence,):
        db.execute(delete(model).where(model.hypothesis_id.in_(
            select(Hypothesis.id).where(Hypothesis.investigation_id == inv.id))))
    for model in (Hypothesis, EvidenceRelationship, EvidenceNode, EvidenceReliability):
        db.execute(delete(model).where(model.investigation_id == inv.id))
    db.flush()

    for r in rec.reliability.values():
        c = r.components
        db.add(EvidenceReliability(
            investigation_id=inv.id, event_id=r.event_id, overall=r.overall, source_reliability=c["source"],
            timestamp_quality=c["timestamp"], completeness=c["completeness"], duplicate_factor=c["duplicate_factor"],
            consistency=c["consistency"], entity_match=c["entity_match"], corroboration=c["corroboration"],
            contradiction_penalty=c["contradiction_penalty"], contradictions=r.contradictions,
            corroborating_event_ids=r.corroborating_event_ids, transformations=r.transformations, formula_version="1.0",
        ))

    node_ids: dict[str, int] = {}
    for key, data in rec.graph.nodes(data=True):
        n = EvidenceNode(
            investigation_id=inv.id, node_key=key[:600], node_type=data.get("node_type", "entity"),
            label=str(data.get("label", key))[:255], event_id=data.get("event_id"),
            attributes={k: v for k, v in data.items() if k not in ("first_seen", "last_seen") and _jsonable(v)},
            first_seen=data.get("first_seen") if isinstance(data.get("first_seen"), datetime) else None,
            last_seen=data.get("last_seen") if isinstance(data.get("last_seen"), datetime) else None,
        )
        db.add(n)
        db.flush()
        node_ids[key] = n.id
    for r in rec.relationships:
        db.add(EvidenceRelationship(
            investigation_id=inv.id, source_node_id=node_ids[r.source], target_node_id=node_ids[r.target],
            relation_type=r.relation_type, first_ts=r.first_ts, last_ts=r.last_ts,
            supporting_event_ids=r.supporting_event_ids, correlation_score=r.correlation_score,
            confidence=r.confidence, causal_level=r.causal_level, explanation=r.explanation,
            score_components={k: v for k, v in r.score_components.items() if _jsonable(v)},
            provenance={"engine": "temporal_evidence_graph", "version": "1.0",
                        "derived_from_event_ids": r.supporting_event_ids},
        ))

    for h in rec.hypotheses:
        status, note = previous.get((h.template_key, h.anchor), ("generated", None))
        comps = dict(h.score_components)
        comps["anchor"] = h.anchor
        row = Hypothesis(
            investigation_id=inv.id, template_key=h.template_key, title=h.title[:200], description=h.description,
            is_benign_explanation=h.is_benign, mitre_techniques=h.mitre_techniques, confidence=h.confidence,
            uncertainty=h.uncertainty, ci_low=h.ci_low, ci_high=h.ci_high, rank=h.rank,
            relative_plausibility=h.relative_plausibility, support_score=h.support,
            contradiction_score=h.contradiction, temporal_consistency=h.temporal_consistency,
            entity_consistency=h.entity_consistency, coverage=h.coverage, missing_evidence=h.missing_evidence,
            stage_assignments={s.stage: {"description": s.description, "required": s.required,
                                         "event_ids": s.event_ids, "score": s.contribution} for s in h.stages},
            reasoning=h.reasoning, score_components=comps, causal_assessment=h.causal_assessment,
            status=status, analyst_note=note,
        )
        db.add(row)
        db.flush()
        for eid, info in h.supporting.items():
            db.add(HypothesisEvidence(hypothesis_id=row.id, event_id=eid, role="supporting", stage=info["stage"],
                                      weight=info["weight"], explanation=info["explanation"]))
        for eid, info in h.contradicting.items():
            db.add(HypothesisEvidence(hypothesis_id=row.id, event_id=eid, role="contradicting", stage=None,
                                      weight=info["weight"], explanation=info["explanation"]))

    top = rec.hypotheses[0] if rec.hypotheses else None
    inv.summary = {
        "n_events": len(rec.items),
        "n_nodes": rec.graph.number_of_nodes(),
        "n_relationships": len(rec.relationships),
        "relationship_levels": _count(r.causal_level for r in rec.relationships),
        "n_hypotheses": len(rec.hypotheses),
        "top_hypothesis": {"title": top.title, "confidence": top.confidence, "is_benign": top.is_benign,
                           "template_key": top.template_key} if top else None,
        "mean_reliability": round(sum(r.overall for r in rec.reliability.values()) / max(1, len(rec.reliability)), 4),
        "n_conflicting_records": sum(1 for r in rec.reliability.values() if r.contradictions),
        "n_duplicates": sum(1 for e in rec.items if e.is_duplicate),
        "unexplained": rec.unexplained,
        "timings_ms": rec.timings_ms,
    }
    inv.last_reconstructed_at = datetime.now(UTC)
    db.commit()
    return inv.summary


def graph_payload(db: Session, inv: Investigation, include_correlations: bool = True) -> dict[str, Any]:
    nodes = list(db.scalars(select(EvidenceNode).where(EvidenceNode.investigation_id == inv.id)))
    edges = list(db.scalars(select(EvidenceRelationship).where(EvidenceRelationship.investigation_id == inv.id)))
    if not include_correlations:
        edges = [e for e in edges if e.relation_type != "correlated_with"]
    return {
        "nodes": [{"id": n.id, "key": n.node_key, "type": n.node_type, "label": n.label, "event_id": n.event_id,
                   "attributes": n.attributes, "first_seen": _iso(n.first_seen), "last_seen": _iso(n.last_seen)}
                  for n in nodes],
        "edges": [{"id": e.id, "source": e.source_node_id, "target": e.target_node_id, "relation_type": e.relation_type,
                   "correlation_score": e.correlation_score, "confidence": e.confidence, "causal_level": e.causal_level,
                   "explanation": e.explanation, "supporting_event_ids": e.supporting_event_ids,
                   "first_ts": _iso(e.first_ts), "last_ts": _iso(e.last_ts), "score_components": e.score_components}
                  for e in edges],
    }


def timeline(db: Session, inv: Investigation) -> list[dict[str, Any]]:
    events = investigation_events(db, inv)
    amap = anomaly_map(db, [e.id for e in events])
    rel = {r.event_id: r for r in db.scalars(select(EvidenceReliability)
                                              .where(EvidenceReliability.investigation_id == inv.id))}
    hyps = list(db.scalars(select(Hypothesis).where(Hypothesis.investigation_id == inv.id).order_by(Hypothesis.rank)))
    tags: dict[int, list[dict]] = {}
    for h in hyps[:6]:
        for stage, info in (h.stage_assignments or {}).items():
            for eid in info.get("event_ids", []):
                tags.setdefault(eid, []).append({"hypothesis_id": h.id, "hypothesis": h.title, "stage": stage,
                                                 "rank": h.rank})
    links: dict[int, list[dict]] = {}
    for e in db.scalars(select(EvidenceRelationship).where(EvidenceRelationship.investigation_id == inv.id,
                                                           EvidenceRelationship.relation_type == "correlated_with")):
        a, b = e.supporting_event_ids[0], e.supporting_event_ids[1]
        links.setdefault(a, []).append({"event_id": b, "confidence": e.confidence, "level": e.causal_level})
        links.setdefault(b, []).append({"event_id": a, "confidence": e.confidence, "level": e.causal_level})
    out = []
    for ev in events:
        d = serialize_event(ev, amap.get(ev.id))
        r = rel.get(ev.id)
        d["reliability"] = r.overall if r else None
        d["contradictions"] = r.contradictions if r else []
        d["hypothesis_stages"] = tags.get(ev.id, [])
        d["related"] = sorted(links.get(ev.id, []), key=lambda x: -x["confidence"])[:5]
        out.append(d)
    return out


def serialize_hypothesis(h: Hypothesis, with_evidence: bool = True) -> dict[str, Any]:
    d = {
        "id": h.id, "investigation_id": h.investigation_id, "template_key": h.template_key, "title": h.title,
        "anchor": (h.score_components or {}).get("anchor", ""), "description": h.description,
        "is_benign_explanation": h.is_benign_explanation, "mitre_techniques": h.mitre_techniques,
        "confidence": h.confidence, "uncertainty": h.uncertainty, "ci_low": h.ci_low, "ci_high": h.ci_high,
        "rank": h.rank, "relative_plausibility": h.relative_plausibility, "support_score": h.support_score,
        "contradiction_score": h.contradiction_score, "temporal_consistency": h.temporal_consistency,
        "entity_consistency": h.entity_consistency, "coverage": h.coverage, "missing_evidence": h.missing_evidence,
        "stage_assignments": h.stage_assignments, "reasoning": h.reasoning, "score_components": h.score_components,
        "causal_assessment": h.causal_assessment, "status": h.status, "analyst_note": h.analyst_note,
        "label": "Hypothesis — not a confirmed finding",
    }
    if with_evidence:
        d["evidence"] = [{"event_id": x.event_id, "role": x.role, "stage": x.stage, "weight": x.weight,
                          "explanation": x.explanation} for x in sorted(h.evidence, key=lambda x: -x.weight)]
    return d


def serialize_investigation(inv: Investigation, n_events: int | None = None) -> dict[str, Any]:
    return {"id": inv.id, "title": inv.title, "description": inv.description, "status": inv.status,
            "priority": inv.priority, "created_by": inv.created_by, "assigned_to": inv.assigned_to,
            "config": inv.config, "summary": inv.summary, "notes": inv.notes, "n_events": n_events,
            "last_reconstructed_at": _iso(inv.last_reconstructed_at), "created_at": _iso(inv.created_at),
            "updated_at": _iso(inv.updated_at)}


def _count(it) -> dict[str, int]:
    out: dict[str, int] = {}
    for x in it:
        out[x] = out.get(x, 0) + 1
    return out


def _iso(d: datetime | None) -> str | None:
    return d.isoformat() if d else None


def _jsonable(v: Any) -> bool:
    return v is None or isinstance(v, (str, int, float, bool, list, dict))


__all__ = ["Evidence", "GraphConfig"]
