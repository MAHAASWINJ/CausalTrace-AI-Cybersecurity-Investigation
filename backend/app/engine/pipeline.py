"""End-to-end reconstruction pipeline over Evidence objects (no database)."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

import networkx as nx

from app.engine.causal import AssociationModel
from app.engine.graph import GraphConfig, PairScore, build_graph
from app.engine.hypotheses import AnalysisContext, HypothesisConfig, score_hypotheses, unexplained_activity
from app.engine.profiles import Profile, build_profile
from app.engine.reliability import ReliabilityConfig, compute_reliability
from app.engine.types import Evidence, HypothesisResult, Relationship, ReliabilityResult


@dataclass
class ReconstructionConfig:
    graph: GraphConfig = field(default_factory=GraphConfig)
    reliability: ReliabilityConfig = field(default_factory=ReliabilityConfig)
    hypotheses: HypothesisConfig = field(default_factory=HypothesisConfig)

    @classmethod
    def from_dict(cls, d: dict | None) -> ReconstructionConfig:
        d = d or {}
        return cls(GraphConfig.from_dict(d.get("graph")), ReliabilityConfig.from_dict(d.get("reliability")),
                   HypothesisConfig.from_dict(d.get("hypotheses")))


@dataclass
class Reconstruction:
    items: list[Evidence]
    reliability: dict[int, ReliabilityResult]
    graph: nx.MultiDiGraph
    relationships: list[Relationship]
    pairs: list[PairScore]
    hypotheses: list[HypothesisResult]
    profile: Profile
    association: AssociationModel
    timings_ms: dict[str, float]

    def context(self, items: list[Evidence] | None = None, config: HypothesisConfig | None = None,
                reliability: dict[int, ReliabilityResult] | None = None) -> AnalysisContext:
        return AnalysisContext(items if items is not None else self.items, reliability or self.reliability,
                               self.profile, self.association, config or self._hcfg)

    _hcfg: HypothesisConfig = field(default_factory=HypothesisConfig)
    unexplained: dict[str, Any] = field(default_factory=dict)


def reconstruct(
    items: list[Evidence],
    history: list[Evidence],
    *,
    config: ReconstructionConfig | None = None,
    entity_confidence: dict[int, float] | None = None,
    transformations: dict[int, list[str]] | None = None,
    profile: Profile | None = None,
    association: AssociationModel | None = None,
) -> Reconstruction:
    cfg = config or ReconstructionConfig()
    t: dict[str, float] = {}
    t0 = time.perf_counter()
    # Habitual-behaviour checks are leave-day-out (see profiles.py), so the full history is used.
    profile = profile or build_profile(history)
    if association is None:
        case = {e.id for e in items}  # an incident must not serve as evidence of its own regularities
        association = AssociationModel([e for e in history if e.id not in case], window=3600)
    t["profiles"] = (time.perf_counter() - t0) * 1000
    t0 = time.perf_counter()
    rel = compute_reliability(items, context=history, profile=profile, entity_confidence=entity_confidence,
                              transformations=transformations, config=cfg.reliability)
    t["reliability"] = (time.perf_counter() - t0) * 1000
    t0 = time.perf_counter()
    G, rels, pairs = build_graph(items, rel, association=association, config=cfg.graph)
    t["graph"] = (time.perf_counter() - t0) * 1000
    t0 = time.perf_counter()
    ctx = AnalysisContext(items, rel, profile, association, cfg.hypotheses)
    hyps = score_hypotheses(ctx)
    t["hypotheses"] = (time.perf_counter() - t0) * 1000
    rec = Reconstruction(items, rel, G, rels, pairs, hyps, profile, association, {k: round(v, 2) for k, v in t.items()})
    rec._hcfg = cfg.hypotheses
    rec.unexplained = unexplained_activity(ctx, hyps)
    return rec
