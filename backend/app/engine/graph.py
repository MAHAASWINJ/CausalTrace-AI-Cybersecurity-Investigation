"""Temporal Evidence Graph (Component 1).

Builds a NetworkX MultiDiGraph whose nodes are events and entities and whose
edges are (a) structural relations recorded in the evidence (``performed_by``,
``authenticated_from``, ``executed_on``, ``connected_to`` ...) and (b) scored
event-to-event ``correlated_with`` relations.

Pair correlation score (configurable weights, default shown):

    corr(i, j) = 0.40·E + 0.25·T + 0.20·A + 0.15·P
    E  weighted Jaccard overlap of entity types (session 1.0, user 1.0, device 0.9,
       src_ip 0.8, process 0.7, dst_ip 0.6, file 0.5, resource 0.4)
    T  exp(-Δt / τ), τ = 900 s, with Δt reduced by the timestamp-uncertainty
       tolerance of the two records
    A  sqrt(a_i · a_j) of normalized anomaly scores (0 when not scored)
    P  progression prior for the ordered event-type pair (kill-chain plausibility)

    confidence(i, j) = corr(i, j) · min(weight_i, weight_j)   (reliability-adjusted)

Edges are directed by observed time only. ``causal_level`` is graded separately
(see ``causal.py``); temporal order is never reported as causation.
"""
from __future__ import annotations

import math
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import networkx as nx

from app.engine.causal import AssociationModel, grade_link
from app.engine.reliability import evidential_weight
from app.engine.types import Evidence, Relationship, ReliabilityResult

ENTITY_WEIGHTS = {"session": 1.0, "user": 1.0, "device": 0.9, "src_ip": 0.8, "process": 0.7, "dst_ip": 0.6,
                  "file": 0.5, "resource": 0.4, "target_user": 1.0}
TS_TOLERANCE = {"exact": 2.0, "assumed_utc": 60.0, "coarse": 300.0, "skewed": 900.0, "missing": 3600.0}

PROGRESSION = {
    ("login_failure", "login_failure"): 0.6,
    ("login_failure", "login_success"): 1.0,
    ("login_success", "process_start"): 0.8,
    ("login_success", "file_access"): 0.7,
    ("login_success", "login_success"): 0.6,
    ("login_success", "privilege_change"): 0.7,
    ("process_start", "network_connection"): 0.8,
    ("process_start", "privilege_change"): 0.9,
    ("process_start", "process_start"): 0.5,
    ("privilege_change", "login_success"): 0.8,
    ("login_success", "account_change"): 0.7,
    ("account_change", "login_success"): 0.9,
    ("privilege_change", "process_start"): 0.7,
    ("file_access", "file_access"): 0.6,
    ("file_access", "network_connection"): 0.8,
    ("file_access", "process_start"): 0.6,
    ("process_start", "file_access"): 0.6,
    ("network_connection", "network_connection"): 0.5,
}


@dataclass
class GraphConfig:
    weights: dict[str, float] = field(default_factory=lambda: {"entity": 0.40, "temporal": 0.25, "anomaly": 0.20,
                                                               "progression": 0.15})
    tau_seconds: float = 900.0
    window_seconds: float = 7200.0
    neighbors_per_entity: int = 4
    min_confidence: float = 0.30

    @classmethod
    def from_dict(cls, d: dict | None) -> GraphConfig:
        c = cls()
        if d:
            c.weights.update({k: float(v) for k, v in d.get("weights", {}).items() if k in c.weights})
            for k in ("tau_seconds", "window_seconds", "min_confidence"):
                if k in d:
                    setattr(c, k, float(d[k]))
            if "neighbors_per_entity" in d:
                c.neighbors_per_entity = int(d["neighbors_per_entity"])
        return c


@dataclass
class PairScore:
    a: int
    b: int
    score: float
    confidence: float
    components: dict[str, float]
    shared: list[str]
    dt: float


def pair_score(a: Evidence, b: Evidence, weight_a: float, weight_b: float, cfg: GraphConfig) -> PairScore | None:
    ka, kb = a.entity_keys(), b.entity_keys()
    if a.ts is None or b.ts is None:
        return None
    if a.ts > b.ts:
        a, b, ka, kb, weight_a, weight_b = b, a, kb, ka, weight_b, weight_a
    shared_vals = set(ka.values()) & set(kb.values())
    if not shared_vals:
        return None
    types_union = set(ka) | set(kb)
    shared_types = {t for t in types_union if ka.get(t) in shared_vals or kb.get(t) in shared_vals}
    denom = sum(ENTITY_WEIGHTS.get(t, 0.3) for t in types_union) or 1.0
    E = sum(ENTITY_WEIGHTS.get(t, 0.3) for t in shared_types) / denom
    tol = TS_TOLERANCE.get(a.timestamp_quality, 60) + TS_TOLERANCE.get(b.timestamp_quality, 60)
    dt = b.ts - a.ts
    T = math.exp(-max(0.0, dt - tol) / cfg.tau_seconds)
    A = math.sqrt(max(0.0, a.anomaly_score or 0.0) * max(0.0, b.anomaly_score or 0.0))
    P = PROGRESSION.get((a.event_type, b.event_type), 0.3)
    w = cfg.weights
    score = (w["entity"] * E + w["temporal"] * T + w["anomaly"] * A + w["progression"] * P) / (sum(w.values()) or 1)
    conf = score * min(weight_a, weight_b)
    return PairScore(a.id, b.id, round(score, 4), round(conf, 4),
                     {"entity_overlap": round(E, 4), "temporal_proximity": round(T, 4), "anomaly": round(A, 4),
                      "progression_prior": P, "reliability_min": round(min(weight_a, weight_b), 4)},
                     sorted(shared_vals), dt)


def candidate_pairs(items: list[Evidence], cfg: GraphConfig) -> set[tuple[int, int]]:
    """For each entity, link each event to its next k neighbours inside the window."""
    chains: dict[str, list[Evidence]] = defaultdict(list)
    for e in items:
        if e.ts is None:
            continue
        for v in set(e.entity_keys().values()):
            chains[v].append(e)
    pairs: set[tuple[int, int]] = set()
    for evs in chains.values():
        evs.sort(key=lambda e: e.ts)
        for i, a in enumerate(evs):
            for b in evs[i + 1 : i + 1 + cfg.neighbors_per_entity]:
                if b.ts - a.ts > cfg.window_seconds:
                    break
                pairs.add((a.id, b.id) if a.id < b.id else (b.id, a.id))
    return pairs


def score_pairs(items: list[Evidence], reliability: dict[int, ReliabilityResult], cfg: GraphConfig) -> list[PairScore]:
    by_id = {e.id: e for e in items}
    out = []
    for i, j in candidate_pairs(items, cfg):
        ps = pair_score(by_id[i], by_id[j], evidential_weight(reliability.get(i)), evidential_weight(reliability.get(j)), cfg)
        if ps:
            out.append(ps)
    return out


def _node_type(key: str) -> str:
    return key.split(":", 1)[0]


def _label(key: str) -> str:
    return key.split(":", 1)[1] if ":" in key else key


def build_graph(
    items: list[Evidence],
    reliability: dict[int, ReliabilityResult],
    *,
    association: AssociationModel | None = None,
    config: GraphConfig | None = None,
) -> tuple[nx.MultiDiGraph, list[Relationship], list[PairScore]]:
    cfg = config or GraphConfig()
    G = nx.MultiDiGraph()
    rels: list[Relationship] = []
    by_id = {e.id: e for e in items}
    structural: dict[tuple[str, str, str], dict[str, Any]] = {}

    def struct(src: str, dst: str, rtype: str, ev: Evidence) -> None:
        k = (src, dst, rtype)
        r = structural.setdefault(k, {"ids": [], "first": ev.timestamp, "last": ev.timestamp})
        r["ids"].append(ev.id)
        if ev.timestamp:
            r["first"] = min(filter(None, [r["first"], ev.timestamp]))
            r["last"] = max(filter(None, [r["last"], ev.timestamp]))

    for e in items:
        en = f"event:{e.id}"
        G.add_node(en, node_type="event", label=f"{e.event_type} #{e.id}", event_id=e.id, event_type=e.event_type,
                   timestamp=e.timestamp.isoformat() if e.timestamp else None, severity=e.severity,
                   anomaly_score=e.anomaly_score, source=e.source, reliability=evidential_weight(reliability.get(e.id)),
                   is_duplicate=e.is_duplicate)
        keys = e.entity_keys()
        for role, key in keys.items():
            if key not in G:
                G.add_node(key, node_type=_node_type(key), label=_label(key), first_seen=e.timestamp, last_seen=e.timestamp)
            else:
                nd = G.nodes[key]
                if e.timestamp:
                    nd["first_seen"] = min(filter(None, [nd.get("first_seen"), e.timestamp]))
                    nd["last_seen"] = max(filter(None, [nd.get("last_seen"), e.timestamp]))
            rtype = {"user": "performed_by", "src_ip": "originated_from", "dst_ip": "targeted", "device": "occurred_on",
                     "process": "involved_process", "file": "touched_file", "resource": "accessed_resource",
                     "session": "in_session"}.get(role, "associated_with")
            struct(en, key, rtype, e)
        u, d, s, p = keys.get("user"), keys.get("device"), keys.get("src_ip"), keys.get("process")
        if u and s and e.event_type in ("login_success", "login_failure"):
            struct(u, s, "authenticated_from", e)
        if u and d and e.event_type in ("login_success", "file_access", "process_start", "privilege_change"):
            struct(u, d, "accessed", e)
        if p and d:
            struct(p, d, "executed_on", e)
        if p and keys.get("file"):
            struct(p, keys["file"], "modified" if e.event_type == "file_modify" else "accessed", e)
        if e.event_type == "network_connection" and e.dst_ip:
            origin = d or s
            if origin:
                cn = f"conn:{e.src_ip or e.device}->{e.dst_ip}:{e.dst_port or '?'}"
                if cn not in G:
                    G.add_node(cn, node_type="connection", label=f"{e.dst_ip}:{e.dst_port or '?'}",
                               first_seen=e.timestamp, last_seen=e.timestamp)
                struct(origin, cn, "connected_to", e)
                struct(cn, f"ip:{e.dst_ip}", "connected_to", e)
                struct(en, cn, "associated_with", e)
        if e.event_type == "privilege_change" and u and keys.get("resource"):
            struct(u, keys["resource"], "modified", e)

    for (src, dst, rtype), info in structural.items():
        ids = sorted(set(info["ids"]))
        w = [evidential_weight(reliability.get(i)) for i in ids]
        conf = round(1 - math.prod(1 - 0.9 * x for x in w), 4)
        expl = f"Recorded in {len(ids)} event(s): " + ", ".join(f"#{i}" for i in ids[:6]) + ("…" if len(ids) > 6 else "")
        G.add_edge(src, dst, key=rtype, relation_type=rtype, supporting_event_ids=ids, correlation_score=1.0,
                   confidence=conf, causal_level="structural", explanation=expl)
        rels.append(Relationship(src, dst, rtype, ids, 1.0, conf, "structural", expl, {"n_events": len(ids)},
                                 info["first"], info["last"]))

    pairs = score_pairs(items, reliability, cfg)
    for ps in pairs:
        if ps.confidence < cfg.min_confidence:
            continue
        a, b = by_id[ps.a], by_id[ps.b]
        if a.ts > b.ts:
            a, b = b, a
        level, why, details = grade_link(a, b, association)
        shared = ", ".join(ps.shared[:4])
        expl = (f"#{a.id} ({a.event_type}) precedes #{b.id} ({b.event_type}) by {_fmt_dt(ps.dt)}; shared {shared}. "
                f"Score {ps.score:.2f} (entity {ps.components['entity_overlap']:.2f}, time "
                f"{ps.components['temporal_proximity']:.2f}, anomaly {ps.components['anomaly']:.2f}, progression "
                f"{ps.components['progression_prior']:.2f}) x reliability {ps.components['reliability_min']:.2f}. {why}")
        comps = dict(ps.components)
        comps.update({k: v for k, v in details.items() if not isinstance(v, dict)})
        G.add_edge(f"event:{a.id}", f"event:{b.id}", key="correlated_with", relation_type="correlated_with",
                   supporting_event_ids=[a.id, b.id], correlation_score=ps.score, confidence=ps.confidence,
                   causal_level=level, explanation=expl, details=details)
        rels.append(Relationship(f"event:{a.id}", f"event:{b.id}", "correlated_with", [a.id, b.id], ps.score,
                                 ps.confidence, level, expl, {**comps, **({"association": details["association"]}
                                                                          if "association" in details else {})},
                                 a.timestamp, b.timestamp))
    return G, rels, pairs


def correlated_clusters(items: list[Evidence], pairs: list[PairScore], min_confidence: float) -> list[set[int]]:
    U = nx.Graph()
    U.add_nodes_from(e.id for e in items)
    U.add_edges_from((p.a, p.b) for p in pairs if p.confidence >= min_confidence)
    return [set(c) for c in nx.connected_components(U)]


def expand_related(
    seeds: list[Evidence],
    pool: list[Evidence],
    reliability: dict[int, ReliabilityResult],
    *,
    config: GraphConfig | None = None,
    hops: int = 2,
    threshold: float | None = None,
    max_events: int = 400,
) -> dict[int, dict[str, Any]]:
    """CausalTrace evidence expansion: starting from seed events, add pool events
    whose reliability-adjusted correlation with the current set exceeds the
    threshold. Returns event_id -> {score, via, shared} for *new* events."""
    cfg = config or GraphConfig()
    thr = cfg.min_confidence if threshold is None else threshold
    pool_sorted = sorted((e for e in pool if e.ts is not None), key=lambda e: (e.ts, e.id))
    pool_by_id = {e.id: e for e in pool_sorted}
    index: dict[str, list[Evidence]] = defaultdict(list)
    for e in pool_sorted:
        for v in set(e.entity_keys().values()):
            index[v].append(e)
    index_ts = {v: [e.ts for e in evs] for v, evs in index.items()}
    # Hub entities (e.g. a file server's address) touch a large share of all events and carry little
    # linking information; they still contribute to pair scores but are not used to generate candidates.
    hub_limit = max(200, int(0.05 * len(pool_sorted)))
    current = {e.id: e for e in seeds}
    frontier = sorted(seeds, key=lambda e: e.id)
    added: dict[int, dict[str, Any]] = {}
    for _ in range(hops):
        best: dict[int, tuple[float, int, list[str]]] = {}
        scored: set[tuple[int, int]] = set()
        for s in frontier:
            if s.ts is None:
                continue
            ws = evidential_weight(reliability.get(s.id))
            for v in sorted(set(s.entity_keys().values())):  # deterministic order (hash-seed independent)
                evs = index.get(v, ())
                if len(evs) > hub_limit:
                    continue
                lo = bisect_left(index_ts[v], s.ts - cfg.window_seconds)
                hi = bisect_right(index_ts[v], s.ts + cfg.window_seconds)
                for c in evs[lo:hi]:
                    if c.id in current or (s.id, c.id) in scored:
                        continue
                    scored.add((s.id, c.id))
                    ps = pair_score(s, c, ws, evidential_weight(reliability.get(c.id)), cfg)
                    if not ps or ps.confidence < thr:
                        continue
                    prev = best.get(c.id)
                    # keep the strongest link; ties go to the lowest seed id (deterministic)
                    if prev is None or ps.confidence > prev[0] or (ps.confidence == prev[0] and s.id < prev[1]):
                        best[c.id] = (ps.confidence, s.id, ps.shared)
        if not best:
            break
        ranked = sorted(best.items(), key=lambda kv: (-kv[1][0], kv[0]))
        frontier = []
        for cid, (score, via, shared) in ranked:
            if len(current) >= max_events:
                break
            ev = pool_by_id[cid]
            current[cid] = ev
            frontier.append(ev)
            added[cid] = {"score": round(score, 4), "via": via, "shared": shared[:4]}
    return added


def _fmt_dt(seconds: float) -> str:
    s = abs(seconds)
    if s < 120:
        return f"{s:.0f}s"
    if s < 7200:
        return f"{s / 60:.1f} min"
    return f"{s / 3600:.1f} h"


def iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None
