"""Counterfactual Analysis Engine (Component 3).

All results here are SIMULATIONS over the recorded evidence. They answer "how
would the hypothesis scores change if ...", never "what happened". Hypothetical
observations created for the discriminating-observation analysis carry
negative ids, ``source='hypothetical'`` and are never persisted as evidence.

Analyses
--------
exclusion               remove events and/or every event mentioning an entity; re-score
evidence_importance     leave-one-out influence of each supporting/contradicting record of
                        the top hypothesis, stage-level ablation, and a greedy minimal set
                        of removals that changes the top-ranked hypothesis
timestamp_sensitivity   Monte-Carlo jitter of timestamps (selected or low-quality records);
                        reports rank stability and confidence spread
discriminating_obs      for two competing hypotheses, which currently-missing observation
                        would most change the confidence gap if it were collected
"""
from __future__ import annotations

import random
from dataclasses import replace
from datetime import timedelta
from typing import Any

from app.engine.hypotheses import TEMPLATE_BY_KEY, AnalysisContext, build_probe, score_hypotheses
from app.engine.reliability import evidential_weight
from app.engine.types import Evidence, HypothesisResult

SIMULATION_NOTICE = ("Simulated analysis: scores are recomputed over modified copies of the recorded evidence. "
                     "Results describe sensitivity of the reasoning, not events that occurred.")


def _key(h: HypothesisResult) -> str:
    return f"{h.template_key}|{h.anchor}"


def _summary(hs: list[HypothesisResult]) -> list[dict[str, Any]]:
    return [{"key": _key(h), "template_key": h.template_key, "title": h.title, "rank": h.rank,
             "confidence": h.confidence, "is_benign": h.is_benign} for h in hs]


def _rescore(ctx: AnalysisContext, items: list[Evidence]) -> list[HypothesisResult]:
    sub = AnalysisContext(items, ctx.reliability, ctx.profile, ctx.association, ctx.config)
    return score_hypotheses(sub)


def compare(before: list[HypothesisResult], after: list[HypothesisResult]) -> dict[str, Any]:
    b = {_key(h): h for h in before}
    a = {_key(h): h for h in after}
    rows = []
    for k in sorted(set(b) | set(a), key=lambda k: (b[k].rank if k in b else 99)):
        hb, ha = b.get(k), a.get(k)
        rows.append({
            "key": k, "title": (hb or ha).title, "is_benign": (hb or ha).is_benign,
            "confidence_before": hb.confidence if hb else None, "confidence_after": ha.confidence if ha else None,
            "rank_before": hb.rank if hb else None, "rank_after": ha.rank if ha else None,
            "delta": round((ha.confidence if ha else 0.0) - (hb.confidence if hb else 0.0), 4),
            "status": "removed" if ha is None else "new" if hb is None else "changed",
        })
    top_b = _key(before[0]) if before else None
    top_a = _key(after[0]) if after else None
    return {"rows": rows, "top_before": top_b, "top_after": top_a, "top_changed": top_b != top_a}


def exclusion(ctx: AnalysisContext, baseline: list[HypothesisResult], *, event_ids: list[int] | None = None,
              entities: list[str] | None = None) -> dict[str, Any]:
    ids = set(event_ids or [])
    ents = set(entities or [])
    removed = [e for e in ctx.items if e.id in ids or (ents & set(e.entity_keys().values()))]
    rm = {e.id for e in removed}
    after = _rescore(ctx, [e for e in ctx.items if e.id not in rm])
    cmp = compare(baseline, after)
    top = cmp["rows"][0] if cmp["rows"] else None
    msg = (f"Excluding {len(rm)} record(s) " + (f"(entities: {', '.join(sorted(ents))}) " if ents else "")
           + ("changes the top-ranked hypothesis." if cmp["top_changed"] else "leaves the top-ranked hypothesis unchanged")
           + (f"; its confidence moves {top['delta']:+.2f}." if top and not cmp["top_changed"] else "."))
    return {"simulated": True, "notice": SIMULATION_NOTICE, "removed_event_ids": sorted(rm), "comparison": cmp,
            "after": _summary(after), "summary": msg}


def evidence_importance(ctx: AnalysisContext, baseline: list[HypothesisResult], max_events: int = 60) -> dict[str, Any]:
    if not baseline:
        return {"simulated": True, "notice": SIMULATION_NOTICE, "events": [], "stages": [], "flip_set": None,
                "summary": "No hypotheses to analyse."}
    top = baseline[0]
    k = _key(top)

    def conf_without(rm: set[int]) -> tuple[float, str | None]:
        res = _rescore(ctx, [e for e in ctx.items if e.id not in rm])
        d = {_key(h): h.confidence for h in res}
        return d.get(k, 0.0), (_key(res[0]) if res else None)

    candidates = list(top.supporting) + list(top.contradicting)
    # rank candidates by their evidential weight so the cap keeps the most influential ones
    by_id = {e.id: e for e in ctx.items}
    candidates.sort(key=lambda i: -(top.supporting.get(i, top.contradicting.get(i, {})).get("weight", 0)))
    rows = []
    for eid in candidates[:max_events]:
        c, new_top = conf_without({eid})
        e = by_id.get(eid)
        rows.append({"event_id": eid, "event_type": e.event_type if e else None,
                     "role": "supporting" if eid in top.supporting else "contradicting",
                     "stage": top.supporting.get(eid, {}).get("stage"), "confidence_without": round(c, 4),
                     "delta": round(c - top.confidence, 4), "top_changes": new_top != k})
    rows.sort(key=lambda r: r["delta"])
    stages = []
    for st in top.stages:
        if not st.event_ids:
            continue
        c, new_top = conf_without(set(st.event_ids))
        stages.append({"stage": st.stage, "n_events": len(st.event_ids), "confidence_without": round(c, 4),
                       "delta": round(c - top.confidence, 4), "top_changes": new_top != k})
    stages.sort(key=lambda r: r["delta"])
    # greedy minimal flip set over supporting events, most influential first
    flip: list[int] = []
    removed: set[int] = set()
    for r in [r for r in rows if r["role"] == "supporting"][:25]:
        removed.add(r["event_id"])
        flip.append(r["event_id"])
        _, new_top = conf_without(removed)
        if new_top != k:
            break
    else:
        flip = []
    critical = [r for r in rows if r["delta"] <= -0.05]
    summary = (f"Top hypothesis '{top.title}' (confidence {top.confidence:.2f}). "
               + (f"Most influential record: #{rows[0]['event_id']} ({rows[0]['delta']:+.2f} when removed). " if rows else "")
               + (f"Removing stage '{stages[0]['stage']}' changes confidence by {stages[0]['delta']:+.2f}. " if stages else "")
               + (f"Removing {len(flip)} record(s) changes the top-ranked hypothesis."
                  if flip else "No removal of up to 25 supporting records changes the top-ranked hypothesis."))
    return {"simulated": True, "notice": SIMULATION_NOTICE, "hypothesis": k, "baseline_confidence": top.confidence,
            "events": rows, "stages": stages, "critical_event_ids": [r["event_id"] for r in critical],
            "flip_set": flip or None, "summary": summary}


def timestamp_sensitivity(ctx: AnalysisContext, baseline: list[HypothesisResult], *, event_ids: list[int] | None = None,
                          jitter_seconds: float = 600.0, samples: int = 30, seed: int = 7) -> dict[str, Any]:
    rng = random.Random(seed)
    if event_ids:
        targets = set(event_ids)
        mode = "selected records"
    else:
        targets = {e.id for e in ctx.items if e.timestamp_quality != "exact" or
                   any(c.get("type") == "ordering_conflict" for c in
                       (ctx.reliability.get(e.id).contradictions if ctx.reliability.get(e.id) else []))}
        mode = "records with non-exact or conflicting timestamps"
        if not targets:
            targets = {e.id for e in ctx.items}
            mode = "all records (no low-quality timestamps found)"
    top_key = _key(baseline[0]) if baseline else None
    base_conf = {_key(h): h.confidence for h in baseline}
    kept = 0
    dist: dict[str, list[float]] = {k: [] for k in base_conf}
    for _ in range(samples):
        items = [replace(e, timestamp=e.timestamp + timedelta(seconds=rng.uniform(-jitter_seconds, jitter_seconds)))
                 if e.id in targets and e.timestamp else e for e in ctx.items]
        res = _rescore(ctx, items)
        d = {_key(h): h.confidence for h in res}
        for k in dist:
            dist[k].append(d.get(k, 0.0))
        kept += bool(res) and _key(res[0]) == top_key
    rows = []
    for k, vals in dist.items():
        vals.sort()
        rows.append({"key": k, "baseline": base_conf[k], "mean": round(sum(vals) / len(vals), 4),
                     "p05": round(vals[int(0.05 * (len(vals) - 1))], 4), "p95": round(vals[int(0.95 * (len(vals) - 1))], 4)})
    rows.sort(key=lambda r: -r["baseline"])
    stability = kept / samples if samples else 1.0
    return {"simulated": True, "notice": SIMULATION_NOTICE, "jitter_seconds": jitter_seconds, "samples": samples,
            "perturbed_event_ids": sorted(targets), "mode": mode, "top_rank_stability": round(stability, 4),
            "hypotheses": rows,
            "summary": (f"With ±{jitter_seconds:.0f}s jitter on {len(targets)} {mode}, the top-ranked hypothesis "
                        f"stayed first in {stability:.0%} of {samples} simulations.")}


def discriminating_observation(ctx: AnalysisContext, baseline: list[HypothesisResult],
                               h1_key: str | None = None, h2_key: str | None = None) -> dict[str, Any]:
    if len(baseline) < 2:
        return {"simulated": True, "notice": SIMULATION_NOTICE, "candidates": [],
                "summary": "At least two competing hypotheses are required."}
    by = {_key(h): h for h in baseline}
    h1 = by.get(h1_key) if h1_key else baseline[0]
    h2 = by.get(h2_key) if h2_key else next((h for h in baseline[1:] if h.is_benign != baseline[0].is_benign), baseline[1])
    if h1 is None or h2 is None or h1 is h2:
        return {"simulated": True, "notice": SIMULATION_NOTICE, "candidates": [], "summary": "Invalid hypothesis pair."}
    gap0 = h1.confidence - h2.confidence
    items_by_id = {e.id: e for e in ctx.items}
    candidates = []
    probe_id = -1
    for h in (h1, h2):
        t = TEMPLATE_BY_KEY[h.template_key]
        anchor_ev = max((items_by_id[i] for i in h.supporting if i in items_by_id),
                        key=lambda e: evidential_weight(ctx.reliability.get(e.id)), default=None)
        last_ts = max((items_by_id[i].timestamp for i in h.supporting if i in items_by_id and items_by_id[i].timestamp),
                      default=None)
        for st_match, st in zip(h.stages, t.stages, strict=True):
            if st_match.contribution > 0.15 or st.probe is None:
                continue
            probe = build_probe(st, anchor_ev, (last_ts + timedelta(minutes=5)) if last_ts else None, probe_id)
            probe_id -= 1
            if probe is None:
                continue
            res = _rescore(ctx, ctx.items + [probe])
            d = {_key(x): x.confidence for x in res}
            gap = d.get(_key(h1), 0.0) - d.get(_key(h2), 0.0)
            candidates.append({
                "for_hypothesis": _key(h), "stage": st.key, "observation": st.description, "collect": st.missing_hint,
                "hypothetical_event": {"event_type": probe.event_type, "user": probe.user, "device": probe.device,
                                       "timestamp": probe.timestamp.isoformat() if probe.timestamp else None},
                "confidence_h1": round(d.get(_key(h1), 0.0), 4), "confidence_h2": round(d.get(_key(h2), 0.0), 4),
                "gap_change": round(gap - gap0, 4), "information_value": round(abs(gap - gap0), 4),
            })
    candidates.sort(key=lambda c: -c["information_value"])
    best = candidates[0] if candidates else None
    return {
        "simulated": True, "notice": SIMULATION_NOTICE, "h1": _key(h1), "h2": _key(h2), "baseline_gap": round(gap0, 4),
        "candidates": candidates,
        "summary": (f"Collecting evidence for '{best['observation']}' ({best['collect']}) would move the confidence gap "
                    f"between the two hypotheses by {best['gap_change']:+.2f} if it were observed."
                    if best else "No unobserved stage with a defined probe distinguishes these hypotheses."),
    }
