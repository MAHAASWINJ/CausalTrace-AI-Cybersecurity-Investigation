"""Evidence Reliability Engine (formula version 1.0).

    R(e) = w_src·S + w_ts·T + w_cmp·C + w_ent·M + w_con·K + w_cor·B

S  source reliability prior (configurable per source)
T  timestamp quality (exact 1.0, assumed_utc 0.75, coarse 0.6, skewed 0.3, missing 0.2),
   multiplied by 0.6 when the event is blamed for an ordering conflict (suspected clock skew)
C  completeness: fraction of the fields expected for the event type that are present
M  entity-matching confidence (lowest normalization confidence among the event's entities)
K  cross-source consistency: max(0, 1 - 0.35·blamed - 0.15·involved) over detected conflicts
B  corroboration: 1 - exp(-0.8·n), n = distinct *other* sources reporting events that share an
   entity within ±10 minutes (duplicates excluded)

Duplicates keep their own R (they are faithful copies) but receive duplicate_factor = 0, so
they add no independent evidential weight downstream: weight(e) = R(e) · duplicate_factor(e).

Conflict rules (each recorded with the counterpart event id for provenance):
  outcome_conflict    same connection (src, dst_ip, dst_port ±120 s) reported allowed/established
                      by one source and blocked/denied by another
  attribute_conflict  a connection reports a source IP for a device that contradicts the
                      device's stable IP mapping observed by a different source
  ordering_conflict   activity inside a session time-stamped >60 s before the logon that opened
                      the session (the non-authentication source is blamed: probable clock skew)
  identity_conflict   one session id associated with different users
"""
from __future__ import annotations

import math
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass, field

from app.engine.entities import is_private_ip
from app.engine.profiles import Profile
from app.engine.types import Evidence, ReliabilityResult

FORMULA_VERSION = "1.0"

DEFAULT_SOURCE_PRIORS = {"endpoint": 0.9, "auth": 0.9, "network": 0.85, "cloud": 0.85, "app": 0.7, "unknown": 0.5}
TIMESTAMP_QUALITY = {"exact": 1.0, "assumed_utc": 0.75, "coarse": 0.6, "skewed": 0.3, "missing": 0.2}
EXPECTED_FIELDS = {
    "login_success": ("user", "src_ip", "device", "outcome"),
    "login_failure": ("user", "src_ip", "device", "outcome"),
    "logout": ("user", "device"),
    "process_start": ("user", "device", "process"),
    "network_connection": ("src_ip", "dst_ip", "dst_port"),
    "file_access": ("user", "device", "file_path"),
    "file_modify": ("user", "device", "file_path"),
    "privilege_change": ("user", "device", "resource"),
    "account_change": ("user", "resource"),
}
OK_OUTCOMES = {"allowed", "allow", "established", "success", "succeeded", "accepted"}
BAD_OUTCOMES = {"blocked", "denied", "deny", "dropped", "rejected", "failure", "failed"}


@dataclass
class ReliabilityConfig:
    weights: dict[str, float] = field(default_factory=lambda: {
        "source": 0.25, "timestamp": 0.20, "completeness": 0.15, "entity_match": 0.10,
        "consistency": 0.20, "corroboration": 0.10,
    })
    source_priors: dict[str, float] = field(default_factory=lambda: dict(DEFAULT_SOURCE_PRIORS))
    corroboration_window: float = 600.0

    @classmethod
    def from_dict(cls, d: dict | None) -> ReliabilityConfig:
        c = cls()
        if d:
            c.weights.update({k: float(v) for k, v in d.get("weights", {}).items() if k in c.weights})
            c.source_priors.update({k: float(v) for k, v in d.get("source_priors", {}).items()})
        return c


def _completeness(e: Evidence) -> float:
    exp = EXPECTED_FIELDS.get(e.event_type)
    if not exp:
        return 1.0 if (e.user or e.device) else 0.5
    return sum(1 for f in exp if getattr(e, f, None) not in (None, "")) / len(exp)


def detect_conflicts(items: list[Evidence], profile: Profile | None,
                     context: list[Evidence] | None = None) -> dict[int, list[dict]]:
    """Return event_id -> list of conflict records (involving events in ``items``)."""
    pool = {e.id: e for e in (context or [])}
    pool.update({e.id: e for e in items})
    evs = [e for e in pool.values() if not e.is_duplicate]
    focus = {e.id for e in items}
    out: dict[int, list[dict]] = defaultdict(list)

    def add(a: Evidence, b: Evidence, ctype: str, detail: str, blamed: int | None) -> None:
        for x, y in ((a, b), (b, a)):
            if x.id in focus:
                out[x.id].append({"type": ctype, "with_event": y.id, "detail": detail, "blamed": blamed == x.id})

    # outcome conflicts on the same connection
    conns = [e for e in evs if e.event_type == "network_connection" and e.dst_ip and e.ts is not None]
    by_dst = defaultdict(list)
    for e in conns:
        by_dst[(e.dst_ip, e.dst_port)].append(e)
    for group in by_dst.values():
        group.sort(key=lambda e: e.ts)
        for i, a in enumerate(group):
            for b in group[i + 1:]:
                if b.ts - a.ts > 120:
                    break
                same_origin = (a.src_ip and a.src_ip == b.src_ip) or (a.device and a.device == b.device)
                oa, ob = (a.outcome or "").lower(), (b.outcome or "").lower()
                if same_origin and a.source != b.source and (
                    (oa in OK_OUTCOMES and ob in BAD_OUTCOMES) or (oa in BAD_OUTCOMES and ob in OK_OUTCOMES)
                ):
                    add(a, b, "outcome_conflict",
                        f"{a.source} reports '{a.outcome}' but {b.source} reports '{b.outcome}' for "
                        f"connection to {a.dst_ip}:{a.dst_port}", None)

    # device/IP attribute conflicts. Only network connections are checked, because there the
    # device is the origin of src_ip; in logon records `device` is the target host.
    if profile:
        for e in evs:
            if e.id not in focus or e.event_type != "network_connection":
                continue
            if not (e.device and e.src_ip and is_private_ip(e.src_ip)) or e.ts is None:
                continue
            expected = profile.device_ip.get(e.device)
            if expected and expected != e.src_ip:
                witnesses = [w for w in evs if w.device == e.device and w.src_ip == expected and w.source != e.source
                             and w.ts is not None and w.event_type == "network_connection"]
                witness = min(witnesses, key=lambda w: abs(w.ts - e.ts), default=None)
                if witness:
                    add(e, witness, "attribute_conflict",
                        f"{e.source} places {e.device} at {e.src_ip}; {witness.source} observes {e.device} at {expected}",
                        e.id)

    # session ordering and identity conflicts
    sessions = defaultdict(list)
    for e in evs:
        if e.session_id:
            sessions[e.session_id].append(e)
    for sess in sessions.values():
        logons = [e for e in sess if e.event_type == "login_success" and e.ts is not None]
        if logons:
            opener = min(logons, key=lambda e: e.ts)
            for e in sess:
                if e is opener or e.ts is None or e.event_type in ("login_success", "login_failure", "logout"):
                    continue
                if e.ts < opener.ts - 60:
                    add(e, opener, "ordering_conflict",
                        f"{e.event_type} in session {e.session_id} is time-stamped {int(opener.ts - e.ts)} s before "
                        f"the logon that opened it (possible clock skew on {e.source}/{e.device})", e.id)
        users = {e.user for e in sess if e.user}
        if len(users) > 1:
            ref = sess[0]
            for e in sess[1:]:
                if e.user and ref.user and e.user != ref.user:
                    add(e, ref, "identity_conflict", f"session {e.session_id} attributed to both {ref.user} and {e.user}",
                        None)
    return out


def compute_reliability(
    items: list[Evidence],
    *,
    context: list[Evidence] | None = None,
    profile: Profile | None = None,
    entity_confidence: dict[int, float] | None = None,
    transformations: dict[int, list[str]] | None = None,
    config: ReliabilityConfig | None = None,
) -> dict[int, ReliabilityResult]:
    cfg = config or ReliabilityConfig()
    conflicts = detect_conflicts(items, profile, context)
    pool = [e for e in (context or items) if not e.is_duplicate and e.ts is not None]
    pool.sort(key=lambda e: e.ts)
    times = [e.ts for e in pool]
    wsum = sum(cfg.weights.values()) or 1.0
    out: dict[int, ReliabilityResult] = {}
    for e in items:
        src = cfg.source_priors.get(e.source, cfg.source_priors.get("unknown", 0.5))
        cs = conflicts.get(e.id, [])
        blamed = sum(1 for c in cs if c["blamed"])
        involved = len(cs) - blamed
        ts_q = TIMESTAMP_QUALITY.get(e.timestamp_quality, 0.5)
        if any(c["blamed"] and c["type"] == "ordering_conflict" for c in cs):
            ts_q *= 0.6
        consistency = max(0.0, 1.0 - 0.35 * blamed - 0.15 * involved)
        corro_ids: list[int] = []
        if e.ts is not None:
            keys = set(e.entity_keys().values())
            lo, hi = bisect_left(times, e.ts - cfg.corroboration_window), bisect_right(times, e.ts + cfg.corroboration_window)
            sources = set()
            for o in pool[lo:hi]:
                if o.id == e.id or o.source == e.source or o.source in sources:
                    continue
                if keys & set(o.entity_keys().values()):
                    sources.add(o.source)
                    corro_ids.append(o.id)
            n_src = len(sources)
        else:
            n_src = 0
        comps = {
            "source": src,
            "timestamp": ts_q,
            "completeness": _completeness(e),
            "entity_match": (entity_confidence or {}).get(e.id, 1.0),
            "consistency": consistency,
            "corroboration": 1.0 - math.exp(-0.8 * n_src),
        }
        overall = sum(cfg.weights[k] * v for k, v in comps.items()) / wsum
        comps["duplicate_factor"] = 0.0 if e.is_duplicate else 1.0
        comps["contradiction_penalty"] = round(1.0 - consistency, 4)
        tr = list((transformations or {}).get(e.id, []))
        if e.is_duplicate:
            tr.append(f"duplicate of event {e.duplicate_of}: retained for provenance, zero independent weight")
        out[e.id] = ReliabilityResult(
            event_id=e.id, overall=round(min(1.0, max(0.0, overall)), 4),
            components={k: round(v, 4) for k, v in comps.items()},
            contradictions=cs, corroborating_event_ids=corro_ids[:20], transformations=tr,
        )
    return out


def evidential_weight(r: ReliabilityResult | None) -> float:
    if r is None:
        return 0.7
    return r.overall * r.components.get("duplicate_factor", 1.0)
