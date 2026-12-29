"""Causal-evidence grading for links between observations.

CausalTrace never asserts causation from temporal order. Each link between two
observations is graded into one of three evidence levels:

mechanistic    an explicit, recorded mechanism connects the two records: the same
               session identifier, a parent/child process relationship, or a
               network connection attributed to the earlier process on the same host.
associational  no recorded mechanism, but in the rest of the event history the later event
               type follows the earlier one more often than it follows other activity of
               the *same* user or device in the *same* part of the day. All of these must
               hold: adjusted risk ratio >= 2; its 95 % confidence interval, computed over
               entities rather than events, stays above 1; at least three entities
               contribute; and the ratio is higher than the one obtained by looking
               backwards in time (a placebo test: two types that merely occur in the same
               bursts of activity precede each other as often as they follow each other).
temporal_only  only temporal order and shared entities connect the records.

Comparing each entity with itself removes every confounder that is constant for it (role,
habits, privileges, amount of activity); the time-of-day strata remove the daily rhythm.
The records of the case under investigation are left out of the history. The E-value states
how strong an unmeasured confounder would have to be to explain the association away.
What remains impossible with recorded data alone is ruling out such a confounder, so an
association raises plausibility and is never reported as causation.
"""
from __future__ import annotations

import math
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from scipy.stats import t as student_t

from app.engine.entities import normalize_process
from app.engine.types import Evidence

ASSOCIATION_RR_THRESHOLD = 2.0
MIN_EXPOSED = 3
MIN_ENTITIES = 3
DAY_PARTS = 4  # six-hour blocks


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
    rr_mh: float | None        # adjusted within entity and part of the day
    ci_low: float | None       # 95 % interval, entities as the independent units
    ci_high: float | None
    rr_backward: float | None  # placebo: the same ratio for "preceded by"
    e_value: float | None      # for the interval limit closest to 1
    entities: int
    exposed: int
    exposed_with_outcome: int
    unexposed: int
    unexposed_with_outcome: int

    @property
    def supported(self) -> bool:
        return (self.rr_mh is not None and self.rr_mh >= ASSOCIATION_RR_THRESHOLD
                and self.ci_low is not None and self.ci_low > 1.0
                and (self.rr_backward is None or self.rr_mh > self.rr_backward))

    def as_dict(self) -> dict[str, Any]:
        return {k: (round(v, 3) if isinstance(v, float) else v) for k, v in self.__dict__.items()}


def e_value(rr: float) -> float:
    """VanderWeele & Ding (2017): the minimum risk ratio an unmeasured confounder needs with both events."""
    return rr + math.sqrt(rr * (rr - 1)) if rr > 1 else 1.0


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
        self._cache: dict[tuple[str, str], AssociationResult] = {}

    def _tables(self, type_a: str, type_b: str, backward: bool) -> dict[tuple[str, int], list[int]]:
        """Per entity and part of the day: exposed with/without the outcome, unexposed with/without it."""
        tables: dict[tuple[str, int], list[int]] = defaultdict(lambda: [0, 0, 0, 0])
        for ent, evs in self.by_entity.items():
            bt = self.type_times.get((ent, type_b), [])
            for e in evs:
                if e.event_type == type_b and type_a != type_b:
                    continue  # outcome events are not units
                if backward:
                    i = bisect_left(bt, e.ts) - 1
                    hit = i >= 0 and bt[i] >= e.ts - self.window
                else:
                    i = bisect_right(bt, e.ts)
                    hit = i < len(bt) and bt[i] <= e.ts + self.window
                part = int(e.ts % 86400 // (86400 / DAY_PARTS))
                tables[(ent, part)][(0 if hit else 1) if e.event_type == type_a else (2 if hit else 3)] += 1
        return tables

    @staticmethod
    def _adjusted(tables: dict[tuple[str, int], list[int]]) -> tuple[float, float | None, float | None, int]:
        """Mantel-Haenszel risk ratio with a cluster-robust interval (entities are the clusters)."""
        num: dict[str, float] = defaultdict(float)
        den: dict[str, float] = defaultdict(float)
        for (ent, _), (a, b, c, d) in tables.items():
            if (a + b) and (c + d):  # only strata with both kinds of activity carry information
                num[ent] += a * (c + d) / (a + b + c + d)
                den[ent] += c * (a + b) / (a + b + c + d)
        n, d = sum(num.values()) + 0.5, sum(den.values()) + 0.5
        k = len(num)
        if k < MIN_ENTITIES:
            return n / d, None, None, k
        # half a pseudo-event on each side keeps the ratio finite; it counts as sampling noise too
        var = sum((num[e] / n - den[e] / d) ** 2 for e in num) * k / (k - 1) + 0.25 / n ** 2 + 0.25 / d ** 2
        margin = float(student_t.ppf(0.975, k - 1)) * math.sqrt(var)
        return n / d, n / d * math.exp(-margin), n / d * math.exp(margin), k

    def association(self, type_a: str, type_b: str) -> AssociationResult:
        key = (type_a, type_b)
        if key in self._cache:
            return self._cache[key]
        tables = self._tables(type_a, type_b, backward=False)
        A, B, C, D = (sum(t[i] for t in tables.values()) for i in range(4))
        rr_crude = rr = low = high = back = None
        entities = 0
        if A + B >= MIN_EXPOSED and C + D > 0:
            rr_crude = ((A + 0.5) / (A + B + 1)) / ((C + 0.5) / (C + D + 1))
            rr, low, high, entities = self._adjusted(tables)
            if rr >= ASSOCIATION_RR_THRESHOLD:
                back = self._adjusted(self._tables(type_a, type_b, backward=True))[0]
        res = AssociationResult(type_a, type_b, rr_crude, rr, low, high, back,
                                e_value(low) if low is not None else None, entities, A + B, A, C + D, C)
        self._cache[key] = res
        return res


def grade_link(a: Evidence, b: Evidence, model: AssociationModel | None) -> tuple[str, str, dict[str, Any]]:
    """Return (level, explanation, details) for an ordered pair a (earlier) -> b."""
    mech = mechanistic_link(a, b)
    if mech:
        return "mechanistic", f"Recorded mechanism: {mech}.", {"mechanism": mech}
    if model is not None and a.event_type != b.event_type:
        assoc = model.association(a.event_type, b.event_type)
        if assoc.supported:
            return ("associational",
                    f"Observational association: '{b.event_type}' follows '{a.event_type}' {assoc.rr_mh:.1f}x as often as it "
                    f"follows other activity of the same user or device at the same time of day (95 % interval "
                    f"{assoc.ci_low:.1f}-{assoc.ci_high:.1f}, {assoc.entities} entities, this case excluded). An unmeasured "
                    f"common cause would need a risk ratio of {assoc.e_value:.1f} with both to explain it. "
                    "Not proof of causation.",
                    {"association": assoc.as_dict()})
    return "temporal_only", "Linked only by temporal order and shared entities; no causal inference is made.", {}
