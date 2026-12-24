"""Causal-evidence grading for links between observations.

CausalTrace never asserts causation from temporal order. Each link between two
observations is graded into one of three evidence levels:

mechanistic    an explicit, recorded mechanism connects the two records: the same
               session identifier, a parent/child process relationship, or a
               network connection attributed to the earlier process on the same host.
associational  no recorded mechanism, but across the event history the later event
               type follows the earlier one (for the same entity, within the window)
               more often than it follows other activity, after Mantel-Haenszel
               stratification on entity activity level (a crude confounder control).
               Reported as an adjusted risk ratio, i.e. an observational association.
temporal_only  only temporal order and shared entities connect the records.

Limitations: units (events) are not independent, the stratification controls only
one confounder, and the history may contain the incident itself. Associational
evidence therefore raises plausibility; it does not establish causation.
"""
from __future__ import annotations

from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

import numpy as np

from app.engine.entities import normalize_process
from app.engine.types import Evidence

ASSOCIATION_RR_THRESHOLD = 2.0
MIN_EXPOSED = 3


def mechanistic_link(a: Evidence, b: Evidence) -> str | None:
    """Return a description of a recorded mechanism linking a -> b, if any."""
    if a.session_id and a.session_id == b.session_id:
        return f"same session {a.session_id}"
    pa = normalize_process(a.process)
    pb_parent = normalize_process(b.parent_process)
    if pa and pb_parent and a.device and a.device == b.device and pa[0] == pb_parent[0]:
        return f"{pb_parent[0]} spawned {normalize_process(b.process)[0] if b.process else 'a child process'} on {a.device}"
    pb = normalize_process(b.process)
    if (pa and pb and b.event_type == "network_connection" and a.event_type == "process_start"
            and a.device and a.device == b.device and pa[0] == pb[0]):
        return f"connection attributed to process {pa[0]} on {a.device}"
    return None


@dataclass
class AssociationResult:
    type_a: str
    type_b: str
    rr_crude: float | None
    rr_mh: float | None
    exposed: int
    exposed_with_outcome: int
    unexposed: int
    unexposed_with_outcome: int

    def as_dict(self) -> dict[str, Any]:
        return {k: (round(v, 3) if isinstance(v, float) else v) for k, v in self.__dict__.items()}


class AssociationModel:
    """Pre-indexes an event history to answer P(B within W | A) vs P(B within W | not A)."""

    def __init__(self, history: list[Evidence], window: float = 3600.0):
        self.window = window
        self.by_entity: dict[str, list[Evidence]] = defaultdict(list)
        for e in history:
            if e.ts is None or e.is_duplicate:
                continue
            key = e.user or e.device
            if key:
                self.by_entity[key].append(e)
        self.type_times: dict[tuple[str, str], list[float]] = defaultdict(list)
        for key, evs in self.by_entity.items():
            evs.sort(key=lambda e: e.ts)
            for e in evs:
                self.type_times[(key, e.event_type)].append(e.ts)
        counts = np.array([len(v) for v in self.by_entity.values()] or [0])
        self.cuts = np.quantile(counts, [1 / 3, 2 / 3]) if len(counts) > 2 else np.array([0, 0])
        self._cache: dict[tuple[str, str], AssociationResult] = {}

    def _stratum(self, n: int) -> int:
        return int(np.searchsorted(self.cuts, n, side="right"))

    def association(self, type_a: str, type_b: str) -> AssociationResult:
        key = (type_a, type_b)
        if key in self._cache:
            return self._cache[key]
        strata = defaultdict(lambda: [0, 0, 0, 0])  # a, b, c, d
        for ent, evs in self.by_entity.items():
            s = strata[self._stratum(len(evs))]
            bt = self.type_times.get((ent, type_b), [])
            for e in evs:
                if e.event_type == type_b and type_a != type_b:
                    continue  # outcome events are not units
                i = bisect_right(bt, e.ts)
                hit = i < len(bt) and bt[i] <= e.ts + self.window
                exposed = e.event_type == type_a
                idx = (0 if hit else 1) if exposed else (2 if hit else 3)
                s[idx] += 1
        A = sum(v[0] for v in strata.values()); B = sum(v[1] for v in strata.values())
        C = sum(v[2] for v in strata.values()); D = sum(v[3] for v in strata.values())
        rr_crude = None
        if A + B >= MIN_EXPOSED and C + D > 0:
            r0 = (C + 0.5) / (C + D + 1)
            rr_crude = ((A + 0.5) / (A + B + 1)) / r0
        num = den = 0.0
        for a, b, c, d in strata.values():
            n = a + b + c + d
            if n == 0:
                continue
            num += a * (c + d) / n
            den += c * (a + b) / n
        rr_mh = None
        if A + B >= MIN_EXPOSED:
            rr_mh = (num + 0.5) / (den + 0.5)
        res = AssociationResult(type_a, type_b, rr_crude, rr_mh, A + B, A, C + D, C)
        self._cache[key] = res
        return res


def grade_link(a: Evidence, b: Evidence, model: AssociationModel | None) -> tuple[str, str, dict[str, Any]]:
    """Return (level, explanation, details) for an ordered pair a (earlier) -> b."""
    mech = mechanistic_link(a, b)
    if mech:
        return "mechanistic", f"Recorded mechanism: {mech}.", {"mechanism": mech}
    if model is not None and a.event_type != b.event_type:
        assoc = model.association(a.event_type, b.event_type)
        if assoc.rr_mh is not None and assoc.rr_mh >= ASSOCIATION_RR_THRESHOLD:
            return ("associational",
                    f"Observational association: '{b.event_type}' follows '{a.event_type}' for the same entity "
                    f"{assoc.rr_mh:.1f}x as often as it follows other activity (Mantel-Haenszel adjusted; "
                    f"n_exposed={assoc.exposed}). Not proof of causation.",
                    {"association": assoc.as_dict()})
    return "temporal_only", "Linked only by temporal order and shared entities; no causal inference is made.", {}
