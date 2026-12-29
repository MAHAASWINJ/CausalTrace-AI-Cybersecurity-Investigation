"""Causal Hypothesis Engine (Component 2).

Generates *competing* explanations — malicious and benign — for a set of
observations and scores each one transparently.

For each hypothesis template with ordered stages k = 1..K:

  strength s(e,k) ∈ [0,1]      how well event e matches stage k (stage predicate)
  weight   w(e) = R(e)·dup(e)   evidential weight from the reliability engine
  stage    S_k = 1 - Π_e (1 - q · w(e) · s(e,k))          noisy-OR, q = 0.6
  coverage Cov = share of *required* stages with S_k > 0.15 (optional stages are reported
                 as "completeness" and never penalise: they are expected to be partly unobserved)
  support  Sup = mean S_k over matched stages and required stages
  contra   Con = 1 - Π_e (1 - q · w(e) · c(e))            c = contradiction strength
  missing  Mis = fraction of required stages with S_k ≤ 0.15
  temporal Tmp = share of cross-stage event pairs in template order, with a tolerance
                 widened by timestamp quality and by detected clock-skew conflicts
  entity   Ent = mean over consecutive matched stages of 1 (shared entity),
                 0.7 (linked through a third event) or 0
  anomaly  Ano = mean normalized anomaly score of supporting events (malicious only)
  explain  Exp = share of the investigation's anomalous evidential weight that the
                 hypothesis accounts for (abductive explanatory power)

  logit = β0 + prior + βcov·Cov + βsup·Sup + βtmp·Tmp + βent·Ent + βano·Ano
          + βexp·Exp − βcon·Con − βmis·Mis − βmin·max(0, min_stages − matched)
  confidence = σ(logit)

Uncertainty: a reliability-dropout bootstrap keeps each record with probability
R(e) (a record is treated as accurate with probability equal to its
reliability) and recomputes the score; the 5th–95th percentile interval is
reported. The weights β are learned from labelled synthetic cases (app.research.learn);
EXPERT_BETA holds the hand-set starting point. A logistic curve per kind of explanation
turns the logit into ``score_components["probability"]``: how often explanations with
that score read their evidence correctly. It is calibrated on synthetic cases; on real
logs it was wrong until refitted with cases of that site (``calibration`` in the
hypothesis configuration). Hypotheses are not mutually exclusive.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

import numpy as np

from app.engine.causal import AssociationModel, grade_link
from app.engine.entities import is_private_ip
from app.engine.graph import TS_TOLERANCE
from app.engine.profiles import Profile, periodic_type
from app.engine.reliability import BAD_OUTCOMES, evidential_weight
from app.engine.types import Evidence, HypothesisResult, ReliabilityResult, StageMatch
from app.services.preprocessing_service import LOG_TAMPER, RECOVERY_INHIBIT, SENSITIVE_PATH, SUSPICIOUS_PROCESS

Q = 0.6
MATCH_THRESHOLD = 0.15
STAGING_TOOL = re.compile(r"(rclone|7z(a)?\.exe|\b7z\b|winrar|rar\.exe|megasync|megacmd|curl.+-T|pscp|scp\.exe|ftp\.exe)", re.I)
PRIV_CMD = re.compile(r"(net1?\.exe\s+(local)?group\s+\S+.*\s/add|add-localgroupmember|\bsudo\b|usermod\s+-aG)", re.I)
RANSOM_FILE = re.compile(r"(\.(locked|encrypted|crypt|enc|lockbit|ryk|conti)$|(readme|restore|recover|decrypt)[^/\\]*\.(txt|html|hta)$)", re.I)
ACCOUNT_CREATED = re.compile(r"(creat|add_user|new_user|enable|useradd|4720|4722)", re.I)
REMOVABLE = re.compile(r"(removable|\busb\b|^[d-z]:[\\/]|/media/|/mnt/usb)", re.I)
TICKET = re.compile(r"\b(CHG|INC|REQ|RITM|TICKET)[-_ ]?\d{3,}", re.I)


EXPERT_BETA = {"intercept": -5.0, "coverage": 2.0, "support": 2.0, "temporal": 1.0, "entity": 1.0, "anomaly": 1.0,
               "explain": 3.0, "contradiction": 3.0, "missing": 1.5, "min_stages": 1.5}
LEARNED_PATH = Path(__file__).with_name("learned_weights.json")  # written by app.research.learn


@lru_cache
def learned_weights() -> dict[str, Any]:
    return json.loads(LEARNED_PATH.read_text(encoding="utf-8")) if LEARNED_PATH.exists() else {}


@dataclass
class HypothesisConfig:
    """Weights learned from labelled cases by default; expert weights with ``use_learned=False`` or as soon as
    a weight is set by hand (calibrated probabilities are then not available)."""

    beta: dict[str, float] = field(default_factory=lambda: dict(EXPERT_BETA))
    priors: dict[str, float] = field(default_factory=lambda: {"malicious": 0.0, "benign": 0.5, "data_quality": -0.5})
    use_learned: bool = True
    bootstrap_samples: int = 100
    use_reliability: bool = True
    use_contradictions: bool = True
    use_temporal: bool = True
    calibration: dict[str, list[float]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        # with use_learned=False a calibration passed in stays; dataclasses.replace relies on this
        learned = learned_weights() if self.use_learned else {}
        if learned:
            self.beta = dict(learned["beta"])
            self.priors = dict(learned["priors"])
            self.calibration = learned["calibration"]

    def probability(self, kind: str, logit: float) -> float | None:
        """Calibrated probability that a hypothesis with this score reads its evidence correctly."""
        if kind not in self.calibration:
            return None
        slope, offset = self.calibration[kind]
        return _sigmoid(slope * logit + offset)

    @classmethod
    def from_dict(cls, d: dict | None) -> HypothesisConfig:
        by_hand = bool(d and (d.get("beta") or d.get("priors")))
        c = cls(use_learned=not by_hand and bool((d or {}).get("use_learned", True)))
        if d:
            c.beta.update({k: float(v) for k, v in d.get("beta", {}).items() if k in c.beta})
            c.priors.update({k: float(v) for k, v in d.get("priors", {}).items() if k in c.priors})
            # a curve fitted on this site's own judged cases: {kind: [slope, offset]}
            c.calibration = {**c.calibration, **{k: [float(v[0]), float(v[1])] for k, v in (d.get("calibration") or {}).items()
                                                 if k in c.priors and len(v) == 2}}
            for k in ("use_reliability", "use_contradictions", "use_temporal"):
                if k in d:
                    setattr(c, k, bool(d[k]))
            if "bootstrap_samples" in d:
                c.bootstrap_samples = max(0, min(1000, int(d["bootstrap_samples"])))
        return c


# ---------------------------------------------------------------------------
# Analysis context with lazily computed shared facts
# ---------------------------------------------------------------------------
class AnalysisContext:
    def __init__(self, items: list[Evidence], reliability: dict[int, ReliabilityResult], profile: Profile,
                 association: AssociationModel | None = None, config: HypothesisConfig | None = None):
        self.items = sorted(items, key=lambda e: (e.ts is None, e.ts or 0, e.id))
        self.by_id = {e.id: e for e in self.items}
        self.reliability = reliability
        self.profile = profile
        self.association = association
        self.config = config or HypothesisConfig()
        self._bursts: dict[str, dict[str, dict]] | None = None
        self._blamed_skew: set[int] | None = None
        self.foreign_logons: dict[str, list[Evidence]] | None = None

    def weight(self, e: Evidence) -> float:
        if not self.config.use_reliability:
            return 0.0 if e.is_duplicate else 1.0
        return evidential_weight(self.reliability.get(e.id))

    def reliability_of(self, e: Evidence) -> float:
        r = self.reliability.get(e.id)
        return r.overall if r else 0.7

    @property
    def bursts(self) -> dict[str, dict[str, dict]]:
        """Failed-login bursts: >= 5 failures within 30 min, keyed by user and by source IP."""
        if self._bursts is None:
            out: dict[str, dict[str, dict]] = {"user": {}, "ip": {}}
            fails = [e for e in self.items if e.event_type == "login_failure" and e.ts is not None and not e.is_duplicate]
            for kind, attr in (("user", "user"), ("ip", "src_ip")):
                groups: dict[str, list[Evidence]] = defaultdict(list)
                for e in fails:
                    v = getattr(e, attr)
                    if v:
                        groups[v].append(e)
                for k, evs in groups.items():
                    best = None
                    j = 0
                    for i in range(len(evs)):
                        while evs[i].ts - evs[j].ts > 1800:
                            j += 1
                        n = i - j + 1
                        if n >= 5 and (best is None or n > best["count"]):
                            best = {"count": n, "start": evs[j].ts, "end": evs[i].ts}
                    if best:
                        best["total"] = len(evs)
                        best["end"] = max(best["end"], evs[-1].ts)
                        out[kind][k] = best
            self._bursts = out
        return self._bursts

    def blamed_skew(self) -> set[int]:
        if self._blamed_skew is None:
            self._blamed_skew = {
                eid for eid, r in self.reliability.items()
                if any(c.get("blamed") and c.get("type") == "ordering_conflict" for c in r.contradictions)
            }
        return self._blamed_skew

    def tolerance(self, a: Evidence, b: Evidence) -> float:
        tol = TS_TOLERANCE.get(a.timestamp_quality, 60) + TS_TOLERANCE.get(b.timestamp_quality, 60)
        if a.id in self.blamed_skew() or b.id in self.blamed_skew():
            tol += 900
        return tol

    def anomalous(self) -> list[Evidence]:
        """Evidence the hypotheses are expected to explain: model-flagged anomalies,
        else medium+ severity records, else everything (computed once)."""
        if not hasattr(self, "_anomalous"):
            flagged = [e for e in self.items if e.is_anomaly and not e.is_duplicate]
            sev = [e for e in self.items if e.severity in ("medium", "high", "critical") and not e.is_duplicate]
            self._anomalous = flagged or sev or [e for e in self.items if not e.is_duplicate]
        return self._anomalous


def _business_hours(e: Evidence) -> bool:
    return bool(e.timestamp and e.timestamp.weekday() < 5 and 7 <= e.timestamp.hour < 19)


def _hour(e: Evidence) -> float | None:
    return e.timestamp.hour + e.timestamp.minute / 60 if e.timestamp else None


def _periodic(e: Evidence, ctx: AnalysisContext) -> bool:
    return ctx.profile.is_periodic(e.user or e.device, periodic_type(e), _hour(e))


def _text(e: Evidence) -> str:
    return f"{e.process or ''} {e.message or ''}"


def _public(ip: str | None) -> bool:
    return is_private_ip(ip) is False


Prior = dict[str, list[tuple[Evidence, float]]]
StagePred = Callable[[Evidence, AnalysisContext, Prior], float | None]
ContraPred = Callable[[Evidence, AnalysisContext, Prior], tuple[float, str] | None]


@dataclass
class Stage:
    key: str
    description: str
    required: bool
    predicate: StagePred
    missing_hint: str
    probe: dict[str, Any] | None = None  # template for a hypothetical observation (counterfactual lab)

    @property
    def omega(self) -> float:
        return 1.0 if self.required else 0.5


@dataclass
class Template:
    key: str
    title: str
    description: str
    kind: str  # malicious / benign / data_quality
    stages: list[Stage]
    contradictions: list[ContraPred]
    mitre: list[dict[str, str]]
    ordered: bool = True
    min_stages: int = 1
    anchor_on: str = "actor"  # "source": one hypothesis per source address instead of per account

    @property
    def is_benign(self) -> bool:
        return self.kind != "malicious"


# ---------------------------------------------------------------------------
# Stage predicates
# ---------------------------------------------------------------------------
def p_credential_attack(e, ctx, prior):
    if e.event_type != "login_failure":
        return None
    b = ctx.bursts
    best = 0.0
    if e.user and e.user in b["user"]:
        best = max(best, min(1.0, b["user"][e.user]["count"] / 10))
    if e.src_ip and e.src_ip in b["ip"]:
        best = max(best, min(1.0, b["ip"][e.src_ip]["count"] / 10))
    return best or None


def p_access_after_attack(e, ctx, prior):
    if e.event_type != "login_success" or e.ts is None:
        return None
    b = ctx.bursts
    ib = b["ip"].get(e.src_ip) if e.src_ip else None
    if ib and e.ts >= ib["start"]:
        return 1.0
    ub = b["user"].get(e.user) if e.user else None
    if ub and ub["start"] <= e.ts <= ub["end"] + 6 * 3600:
        return 0.8
    return None


def p_suspicious_access(e, ctx, prior):
    s = p_access_after_attack(e, ctx, prior)
    if s:
        return s
    if e.event_type != "login_success" or not e.user:
        return None
    if ctx.profile.habitual_ip(e.user, e.src_ip, e.timestamp):
        return None
    if _public(e.src_ip):
        return 0.6
    return 0.5 if not ctx.profile.habitual_privileged(e.user, e.timestamp) else None


def _accessed(prior: Prior, *stages: str) -> list[tuple[Evidence, float]]:
    return [x for s in stages for x in prior.get(s, [])]


def p_post_access(e, ctx, prior):
    if e.event_type in ("login_failure", "login_success", "logout") or e.ts is None:
        return None
    for a, _ in _accessed(prior, "account_access"):
        if a.session_id and a.session_id == e.session_id:
            return 0.9
        if a.user and a.user == e.user and a.ts is not None and 0 <= e.ts - a.ts <= 4 * 3600:
            return 0.6
    return None


def p_execution(e, ctx, prior):
    if e.event_type == "process_start" and SUSPICIOUS_PROCESS.search(_text(e)):
        return 1.0
    return None


def p_c2(e, ctx, prior):
    if e.event_type != "network_connection" or not _public(e.dst_ip) or e.ts is None:
        return None
    for x, _ in _accessed(prior, "execution"):
        if x.device and x.device == e.device and x.ts is not None and -ctx.tolerance(x, e) <= e.ts - x.ts <= 1800:
            return 0.9 if e.process else 0.7
    return None


def p_priv_escalation(e, ctx, prior):
    if e.event_type == "privilege_change" and (e.outcome or "").lower() not in BAD_OUTCOMES:
        return 0.3 if ctx.profile.habitual_privileged(e.user, e.timestamp) else 1.0
    if e.event_type == "process_start" and PRIV_CMD.search(_text(e)):
        return 0.9
    return None


def p_foothold(e, ctx, prior):
    if e.event_type in ("login_success", "process_start") and e.user and not ctx.profile.habitual_privileged(e.user, e.timestamp):
        if any(x.user == e.user for x in ctx.items if x.event_type == "privilege_change" and x.ts and e.ts and x.ts >= e.ts):
            return 0.5
    return None


def p_privileged_use(e, ctx, prior):
    if e.ts is None:
        return None
    for x, _ in _accessed(prior, "escalation"):
        if x.user and x.user == e.user and x.ts is not None and 0 < e.ts - x.ts <= 4 * 3600:
            if e.event_type in ("login_success", "account_change") or (
                e.event_type == "process_start" and SUSPICIOUS_PROCESS.search(_text(e))):
                return 0.7
    return None


def p_lateral(e, ctx, prior):
    if e.event_type != "login_success" or not e.user or not e.device or e.ts is None:
        return None
    # a source that is not an address (some logs record the computer's name) counts as internal
    if not e.src_ip or _public(e.src_ip) or ctx.profile.habitual_device(e.user, e.device, e.timestamp):
        return None
    others = {x.device for x in ctx.items if x.event_type == "login_success" and x.user == e.user and x.device
              and x.device != e.device and x.ts is not None and abs(x.ts - e.ts) <= 3600
              and not ctx.profile.habitual_device(e.user, x.device, x.timestamp)}
    return 0.9 if others else 0.6


def _foreign_logon(e: Evidence, ctx: AnalysisContext) -> bool:
    return (e.event_type == "login_success" and bool(e.user and e.src_ip) and e.ts is not None
            and not ctx.profile.habitual_ip(e.user, e.src_ip, e.timestamp))


def p_foreign_accounts(e, ctx, prior):
    """Several accounts appear on one address that none of them normally uses."""
    if not _foreign_logon(e, ctx):
        return None
    if ctx.foreign_logons is None:
        ctx.foreign_logons = defaultdict(list)
        for x in ctx.items:
            if _foreign_logon(x, ctx):
                ctx.foreign_logons[x.src_ip].append(x)
    users = {x.user for x in ctx.foreign_logons[e.src_ip] if abs(x.ts - e.ts) <= 86400}
    return 1.0 if len(users) >= 3 else 0.5 if len(users) == 2 else None


def p_mass_modification(e, ctx, prior):
    if e.event_type != "file_modify" or e.ts is None:
        return None
    actor = e.user or e.device
    n = sum(1 for x in ctx.items if x.event_type == "file_modify" and (x.user or x.device) == actor
            and x.ts is not None and abs(x.ts - e.ts) <= 600 and not x.is_duplicate)
    if n >= 5 and RANSOM_FILE.search(e.file_path or ""):
        return 1.0
    return min(1.0, n / 40) if n >= 15 else None


def p_recovery_inhibited(e, ctx, prior):
    return 1.0 if e.event_type == "process_start" and RECOVERY_INHIBIT.search(_text(e)) else None


def p_account_created(e, ctx, prior):
    if e.event_type != "account_change" or (e.outcome or "").lower() in BAD_OUTCOMES:
        return None
    if not ACCOUNT_CREATED.search(f"{e.action or ''} {e.message or ''}"):
        return None
    return 0.3 if ctx.profile.habitual_privileged(e.user, e.timestamp) else 1.0


def _created_account(e: Evidence) -> str | None:
    if e.event_type == "account_change" and (e.resource or "").lower().startswith("user:"):
        return e.resource[5:].strip().lower() or None
    return None


def p_created_account_used(e, ctx, prior):
    if not e.user or e.ts is None or e.event_type not in ("login_success", "process_start", "file_access"):
        return None
    return 0.9 if any(_created_account(x) == e.user.lower() and x.ts is not None and x.ts <= e.ts + ctx.tolerance(x, e)
                      for x, _ in _accessed(prior, "account_created")) else None


def p_own_bulk_access(e, ctx, prior):
    if not e.user or not ctx.profile.habitual_device(e.user, e.device, e.timestamp) or e.user in ctx.bursts["user"]:
        return None
    return p_collection(e, ctx, prior)


def p_removal(e, ctx, prior):
    if e.event_type in ("file_modify", "file_access") and REMOVABLE.search(e.file_path or ""):
        return 0.8
    return p_transfer(e, ctx, prior)


def p_log_tampering(e, ctx, prior):
    return 1.0 if e.event_type == "process_start" and LOG_TAMPER.search(_text(e)) else None


def p_near_tampering(e, ctx, prior):
    if e.ts is None or not (p_execution(e, ctx, prior) or p_priv_escalation(e, ctx, prior) or p_staging(e, ctx, prior)):
        return None
    return 0.7 if any(x.device == e.device and x.id != e.id and x.ts is not None and abs(x.ts - e.ts) <= 7200
                      for x, _ in _accessed(prior, "tampering")) else None


def p_new_location(e, ctx, prior):
    if not _foreign_logon(e, ctx) or not _public(e.src_ip):
        return None
    if e.user in ctx.bursts["user"] or e.src_ip in ctx.bursts["ip"]:
        return None
    others = {x.user for x in ctx.items if x.event_type in ("login_success", "login_failure") and x.src_ip == e.src_ip}
    return 0.9 if others == {e.user} else None


def p_collection(e, ctx, prior):
    if e.event_type not in ("file_access", "file_modify") or e.ts is None:
        return None
    actor = e.user or e.device
    n = sum(1 for x in ctx.items if x.event_type in ("file_access", "file_modify") and (x.user or x.device) == actor
            and x.ts is not None and abs(x.ts - e.ts) <= 1800 and not x.is_duplicate)
    sensitive = bool(e.file_path and SENSITIVE_PATH.search(e.file_path))
    if n >= 8 or (sensitive and n >= 3):
        return min(1.0, n / 20 + (0.2 if sensitive else 0.0))
    return None


def p_staging(e, ctx, prior):
    if e.event_type == "process_start" and STAGING_TOOL.search(_text(e)):
        return 0.8
    return None


def p_transfer(e, ctx, prior):
    if e.event_type != "network_connection" or not _public(e.dst_ip):
        return None
    if (e.outcome or "").lower() in BAD_OUTCOMES:
        return None  # a blocked connection is not a transfer; it is weighed as counter-evidence
    b = e.bytes_out or 0
    s = 1.0 if b >= 50_000_000 else 0.6 if b >= 5_000_000 else 0.0
    from app.services.preprocessing_service import COMMON_PORTS
    if e.dst_port and e.dst_port not in COMMON_PORTS:
        s = max(s, 0.5)
    return s or None


def p_admin_change(e, ctx, prior):
    if e.event_type not in ("privilege_change", "account_change") or not _business_hours(e):
        return None
    ticket = bool(TICKET.search(_text(e)))
    if ctx.profile.habitual_privileged(e.user, e.timestamp):
        return 1.0 if ticket else 0.8
    # change-management evidence supports authorisation even for a first observed change
    return 0.7 if ticket else None


def p_admin_logon(e, ctx, prior):
    if e.event_type == "login_success" and ctx.profile.habitual_privileged(e.user, e.timestamp) and \
            ctx.profile.habitual_ip(e.user, e.src_ip, e.timestamp):
        return 0.6
    return None


def p_periodic(e, ctx, prior):
    if _periodic(e, ctx) and not (e.event_type == "network_connection" and _public(e.dst_ip)):
        return 1.0
    return None


def p_few_failures(e, ctx, prior):
    if e.event_type != "login_failure" or not e.user or e.ts is None:
        return None
    n = sum(1 for x in ctx.items if x.event_type == "login_failure" and x.user == e.user and x.ts is not None
            and abs(x.ts - e.ts) <= 600 and not x.is_duplicate)
    if n <= 3 and (ctx.profile.habitual_ip(e.user, e.src_ip, e.timestamp) or ctx.profile.habitual_device(e.user, e.device, e.timestamp)):
        return 1.0
    return None


def p_recovery(e, ctx, prior):
    if e.event_type != "login_success" or e.ts is None:
        return None
    for f, _ in _accessed(prior, "few_failures"):
        if f.user == e.user and f.ts is not None and 0 <= e.ts - f.ts <= 300 and (f.src_ip == e.src_ip or f.device == e.device):
            return 1.0
    return None


def p_low_quality(e, ctx, prior):
    r = ctx.reliability.get(e.id)
    if e.is_duplicate:
        return 0.6
    if r is None:
        return None
    if r.contradictions:
        return 0.7
    if r.overall < 0.65:
        return round(1 - r.overall, 3)
    return None


# ---------------------------------------------------------------------------
# Contradiction predicates
# ---------------------------------------------------------------------------
def c_access_habitual(e, ctx, prior):
    for a, _ in prior.get("account_access", []):
        if a.id == e.id and ctx.profile.habitual_ip(e.user, e.src_ip, e.timestamp) and ctx.profile.habitual_device(e.user, e.device, e.timestamp):
            return 0.7, "Successful logon came from the account's habitual IP address and device."
    return None


def c_failures_from_own_device(e, ctx, prior):
    if e.event_type == "login_failure" and ctx.profile.habitual_ip(e.user, e.src_ip, e.timestamp) and \
            ctx.profile.habitual_device(e.user, e.device, e.timestamp):
        return 0.4, "Failed logon originated from the account's habitual IP and device (consistent with user error)."
    return None


def c_admin_pattern(e, ctx, prior):
    if e.event_type not in ("privilege_change", "account_change") or not _business_hours(e):
        return None
    ticket = bool(TICKET.search(_text(e)))
    if ctx.profile.habitual_privileged(e.user, e.timestamp):
        s = 0.9 if ticket else 0.7
        return s, "Change made by an account that routinely performs administrative changes, in business hours" + \
            (", with a change-ticket reference." if ticket else ".")
    if ticket:
        return 0.6, "Change made in business hours with a change-ticket reference (first observed change by this account)."
    return None


def c_admin_lateral(e, ctx, prior):
    if e.event_type == "login_success" and ctx.profile.habitual_privileged(e.user, e.timestamp) and _business_hours(e):
        return 0.6, "Remote logon by an administrative account during business hours."
    return None


def c_shared_source(e, ctx, prior):
    n = ctx.profile.regular_users_of(e.src_ip, e.timestamp) if e.event_type == "login_success" else 0
    if n >= 3:
        return min(0.9, 0.5 + 0.1 * n), f"{n} accounts regularly log on from {e.src_ip} (shared host, proxy or jump server)."
    return None


def c_mass_change_by_actor(e, ctx, prior):
    if p_recovery_inhibited(e, ctx, prior) or p_log_tampering(e, ctx, prior):
        acting = {x.user for st in prior.values() for x, _ in st}
        if e.user in acting:
            return 0.9, "The same account disabled recovery or logging."
    return None


def c_transfer_blocked(e, ctx, prior):
    if e.event_type != "network_connection" or (e.outcome or "").lower() not in BAD_OUTCOMES:
        return None
    for t, _ in _accessed(prior, "transfer", "exfiltration"):
        if t.id != e.id and t.dst_ip == e.dst_ip and t.ts is not None and e.ts is not None and abs(t.ts - e.ts) <= 300:
            return 0.9, f"{e.source} reports the connection to {e.dst_ip}:{e.dst_port} as {e.outcome}; " \
                        "the transfer may not have completed."
    return None


def c_periodic_activity(e, ctx, prior):
    if _periodic(e, ctx):
        return 0.5, "Matches a recurring scheduled pattern observed on other days."
    return None


def c_burst_on_actor(e, ctx, prior):
    if e.event_type == "login_failure" and e.user and e.user in ctx.bursts["user"]:
        acting = {x.user for st in prior.values() for x, _ in st}
        if e.user in acting:
            return 0.9, f"Burst of failed logons against {e.user} precedes the activity."
    return None


def c_suspicious_by_actor(e, ctx, prior):
    if e.event_type == "process_start" and SUSPICIOUS_PROCESS.search(_text(e)):
        acting = {x.user for st in prior.values() for x, _ in st} | {x.device for st in prior.values() for x, _ in st}
        if e.user in acting or e.device in acting:
            return 0.9, "Suspicious command line executed by the same account or on the same host."
    return None


def c_external_logon_by_actor(e, ctx, prior):
    if e.event_type == "login_success" and _public(e.src_ip) and not ctx.profile.habitual_ip(e.user, e.src_ip, e.timestamp):
        acting = {x.user for st in prior.values() for x, _ in st}
        if e.user in acting:
            return 0.8, f"Logon by {e.user} from an unfamiliar public address {e.src_ip}."
    return None


def c_nonhabitual_priv(e, ctx, prior):
    if e.event_type == "privilege_change" and not ctx.profile.habitual_privileged(e.user, e.timestamp):
        return 0.8, f"Privilege change by {e.user}, who has no history of administrative changes."
    return None


def c_external_transfer(e, ctx, prior):
    if e.event_type == "network_connection" and _public(e.dst_ip) and (e.bytes_out or 0) >= 5_000_000:
        return 0.9, f"Large transfer ({(e.bytes_out or 0) / 1e6:.0f} MB) to public address {e.dst_ip}."
    return None


def c_reliable_anomaly(e, ctx, prior):
    r = ctx.reliability.get(e.id)
    if e.is_anomaly and r and r.overall >= 0.8 and not r.contradictions:
        return 0.5, "Anomalous record with high reliability and no detected conflicts."
    return None


def c_burst_errors(e, ctx, prior):
    if e.event_type == "login_failure" and ((e.user and e.user in ctx.bursts["user"]) or
                                            (e.src_ip and e.src_ip in ctx.bursts["ip"])):
        return 0.9, "Failure volume exceeds what a mistyped password explains (>= 5 within 30 min)."
    if e.event_type == "login_failure" and _public(e.src_ip) and not ctx.profile.habitual_ip(e.user, e.src_ip, e.timestamp):
        return 0.8, f"Failures came from an unfamiliar public address {e.src_ip}."
    return None


# Counter-evidence that bears on one stage only (stage keys as used by the templates).
STAGE_TARGETS = {c_transfer_blocked: ("transfer", "exfiltration")}

REINTERPRETATIONS = {c_access_habitual, c_admin_pattern, c_admin_lateral, c_periodic_activity, c_reliable_anomaly,
                     c_burst_errors, c_failures_from_own_device, c_shared_source}


def _t(tid: str, name: str, tactic: str) -> dict[str, str]:
    return {"id": tid, "name": name, "tactic": tactic,
            "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"}


TEMPLATES: list[Template] = [
    Template(
        "credential_compromise", "Credential compromise via password guessing",
        "Repeated failed authentication followed by a successful logon for the targeted account or from the "
        "attacking address, optionally followed by activity in the resulting session.",
        "malicious",
        [Stage("credential_attack", "Burst of failed logons (>= 5 in 30 min) against an account or from one IP",
               True, p_credential_attack, "Authentication logs showing repeated failures.",
               {"event_type": "login_failure"}),
         Stage("account_access", "Successful logon for the targeted account or from the attacking IP", True,
               p_access_after_attack, "A successful logon after the failures (authentication/VPN logs).",
               {"event_type": "login_success"}),
         Stage("post_access", "Activity in the session after the successful logon", False, p_post_access,
               "Endpoint or file-server telemetry for the session after logon.",
               {"event_type": "file_access"})],
        [c_access_habitual, c_failures_from_own_device],
        [_t("T1110", "Brute Force", "Credential Access"), _t("T1078", "Valid Accounts", "Initial Access")],
    ),
    Template(
        "privilege_escalation", "Unauthorized privilege escalation",
        "An account without a history of administrative changes gains elevated privileges, optionally followed "
        "by use of those privileges.",
        "malicious",
        [Stage("foothold", "Prior activity of the account before the change", False, p_foothold,
               "Logon or process activity by the account before the change."),
         Stage("escalation", "Privilege or group-membership change / elevation command", True, p_priv_escalation,
               "Directory or endpoint audit records of the privilege change.",
               {"event_type": "privilege_change", "outcome": "success"}),
         Stage("privileged_use", "Use of new privileges (remote logons, account changes)", False, p_privileged_use,
               "Logons or administrative actions after the change.", {"event_type": "login_success"})],
        [c_admin_pattern],
        [_t("T1068", "Exploitation for Privilege Escalation", "Privilege Escalation"),
         _t("T1098", "Account Manipulation", "Persistence"),
         _t("T1078.003", "Valid Accounts: Local Accounts", "Privilege Escalation")],
    ),
    Template(
        "lateral_movement", "Lateral movement with valid credentials",
        "An account authenticates to hosts it does not normally use from inside the network within a short period.",
        "malicious",
        [Stage("remote_logons", "Internal logons to unfamiliar hosts", True, p_lateral,
               "Authentication logs on the destination hosts.", {"event_type": "login_success"}),
         Stage("remote_activity", "Activity on the newly accessed hosts", False, p_collection,
               "File or process telemetry on the destination hosts.", {"event_type": "file_access"})],
        [c_admin_lateral],
        [_t("T1021", "Remote Services", "Lateral Movement"), _t("T1078", "Valid Accounts", "Defense Evasion")],
    ),
    Template(
        "data_exfiltration", "Data collection and exfiltration",
        "Bulk access to files followed by a large or unusual outbound transfer to a public address.",
        "malicious",
        [Stage("collection", "Bulk or sensitive file access", False, p_collection,
               "File-server audit logs for the period before the transfer.", {"event_type": "file_access"}),
         Stage("staging", "Archive / transfer tool execution", False, p_staging,
               "Endpoint process telemetry on the transferring host.", {"event_type": "process_start"}),
         Stage("transfer", "Large or unusual-port transfer to a public address", True, p_transfer,
               "Firewall/proxy records with byte counts.",
               {"event_type": "network_connection", "bytes_out": 100_000_000, "dst_ip": "203.0.113.250"})],
        [c_transfer_blocked, c_periodic_activity],
        [_t("T1039", "Data from Network Shared Drive", "Collection"),
         _t("T1048", "Exfiltration Over Alternative Protocol", "Exfiltration"),
         _t("T1041", "Exfiltration Over C2 Channel", "Exfiltration")],
    ),
    Template(
        "malicious_execution", "Malicious command execution with outbound communication",
        "A living-off-the-land or obfuscated command line, optionally followed by a connection to a public address.",
        "malicious",
        [Stage("execution", "Suspicious / obfuscated command line", True, p_execution,
               "Endpoint process-creation telemetry with command lines.", {"event_type": "process_start"}),
         Stage("c2", "Outbound connection from the same host shortly after", False, p_c2,
               "Network telemetry from the host after execution.", {"event_type": "network_connection"})],
        [],
        [_t("T1059.001", "Command and Scripting Interpreter: PowerShell", "Execution"),
         _t("T1071", "Application Layer Protocol", "Command and Control")],
    ),
    Template(
        "multi_stage_intrusion", "Multi-stage intrusion",
        "A chained sequence: initial access, execution, privilege escalation, lateral movement, collection and "
        "exfiltration. At least three stages must be observed.",
        "malicious",
        [Stage("credential_attack", "Credential attack", False, p_credential_attack,
               "Authentication failures preceding access.", {"event_type": "login_failure"}),
         Stage("account_access", "Initial access (unfamiliar or post-attack logon)", True, p_suspicious_access,
               "Authentication or VPN logs for the initial access.", {"event_type": "login_success"}),
         Stage("execution", "Suspicious execution", False, p_execution,
               "Endpoint process-creation telemetry.", {"event_type": "process_start"}),
         Stage("escalation", "Privilege escalation", False, p_priv_escalation,
               "Privilege-change audit records.", {"event_type": "privilege_change", "outcome": "success"}),
         Stage("lateral_movement", "Lateral movement", False, p_lateral,
               "Logons on additional internal hosts.", {"event_type": "login_success"}),
         Stage("collection", "Collection", False, p_collection,
               "File-access audit records.", {"event_type": "file_access"}),
         Stage("exfiltration", "Exfiltration", False, p_transfer,
               "Outbound transfer records with byte counts.",
               {"event_type": "network_connection", "bytes_out": 100_000_000, "dst_ip": "203.0.113.250"})],
        [c_admin_pattern, c_transfer_blocked, c_periodic_activity],
        [_t("T1110", "Brute Force", "Credential Access"), _t("T1078", "Valid Accounts", "Initial Access"),
         _t("T1059.001", "Command and Scripting Interpreter: PowerShell", "Execution"),
         _t("T1068", "Exploitation for Privilege Escalation", "Privilege Escalation"),
         _t("T1021", "Remote Services", "Lateral Movement"),
         _t("T1039", "Data from Network Shared Drive", "Collection"),
         _t("T1048", "Exfiltration Over Alternative Protocol", "Exfiltration")],
        min_stages=3,
    ),
    Template(
        "stolen_credentials", "Stolen credentials used from one computer",
        "Several accounts log on from an address that none of them normally uses. Every single logon looks valid; "
        "the pattern does not.",
        "malicious",
        [Stage("foreign_accounts", "Accounts appearing on an address that is new to them", True, p_foreign_accounts,
               "Authentication logs with source addresses.", {"event_type": "login_success"}),
         Stage("new_hosts", "Logons to hosts the accounts do not normally use", False, p_lateral,
               "Authentication logs on the destination hosts.", {"event_type": "login_success"}),
         Stage("activity", "Activity of those accounts afterwards", False, p_collection,
               "File or process telemetry on the destination hosts.", {"event_type": "file_access"})],
        [c_shared_source, c_admin_lateral],
        [_t("T1078", "Valid Accounts", "Initial Access"), _t("T1550", "Use Alternate Authentication Material", "Lateral Movement"),
         _t("T1021", "Remote Services", "Lateral Movement")], anchor_on="source",
    ),
    Template(
        "ransomware", "Ransomware or mass file destruction",
        "Many files are changed within minutes by one account or host, typically after backups or recovery "
        "options were disabled.",
        "malicious",
        [Stage("recovery_inhibited", "Backups or recovery disabled", False, p_recovery_inhibited,
               "Endpoint process telemetry with command lines.", {"event_type": "process_start"}),
         Stage("mass_modification", "Mass file modification", True, p_mass_modification,
               "File-server audit logs including writes and renames.", {"event_type": "file_modify"})],
        [c_periodic_activity],
        [_t("T1486", "Data Encrypted for Impact", "Impact"), _t("T1490", "Inhibit System Recovery", "Impact")],
    ),
    Template(
        "account_persistence", "Persistence through a new account",
        "An account without administrative history creates or enables another account, which is then used.",
        "malicious",
        [Stage("account_created", "Account created or enabled by an unusual actor", True, p_account_created,
               "Directory audit records of account changes.", {"event_type": "account_change", "action": "create_user"}),
         Stage("created_account_used", "Activity of the created account", False, p_created_account_used,
               "Authentication logs of the created account.", {"event_type": "login_success"})],
        [c_admin_pattern],
        [_t("T1136", "Create Account", "Persistence"), _t("T1098", "Account Manipulation", "Persistence")],
    ),
    Template(
        "insider_data_theft", "Data removal by an authorised user",
        "An account reads unusually many or sensitive files from its own device and moves data to removable media "
        "or an outside address. There is no sign that anyone else uses the account.",
        "malicious",
        [Stage("bulk_access", "Bulk or sensitive access from the user's own device", True, p_own_bulk_access,
               "File-server audit logs.", {"event_type": "file_access"}),
         Stage("removal", "Copy to removable media or an outside address", True, p_removal,
               "Endpoint device-control logs, or firewall records with byte counts.",
               {"event_type": "network_connection", "bytes_out": 100_000_000, "dst_ip": "203.0.113.250"})],
        [c_burst_on_actor, c_external_logon_by_actor, c_suspicious_by_actor, c_periodic_activity],
        [_t("T1052", "Exfiltration Over Physical Medium", "Exfiltration"),
         _t("T1567", "Exfiltration Over Web Service", "Exfiltration")],
    ),
    Template(
        "defense_evasion", "Logging or protection disabled",
        "Logs are cleared or security tools are stopped, which hides other activity on the host.",
        "malicious",
        [Stage("tampering", "Logs cleared or protection stopped", True, p_log_tampering,
               "Endpoint process telemetry with command lines.", {"event_type": "process_start"}),
         Stage("covered_activity", "Suspicious activity on the same host around that time", False, p_near_tampering,
               "Copies of the host's logs forwarded before they were cleared.", {"event_type": "process_start"})],
        [c_periodic_activity],
        [_t("T1070.001", "Indicator Removal: Clear Windows Event Logs", "Defense Evasion"),
         _t("T1562.001", "Impair Defenses: Disable or Modify Tools", "Defense Evasion")],
    ),
    Template(
        "benign_new_location", "Legitimate sign-in from a new location",
        "One account signs in from an outside address it has not used before, without failed attempts and without "
        "other accounts using that address, as when travelling.",
        "benign",
        [Stage("new_location", "Single-account sign-in from a new outside address", True, p_new_location,
               "Travel or remote-work confirmation from the user.")],
        [c_burst_on_actor, c_suspicious_by_actor, c_nonhabitual_priv, c_external_transfer, c_mass_change_by_actor],
        [], ordered=False,
    ),
    Template(
        "benign_admin_activity", "Legitimate administrative activity",
        "Privilege or account changes by an account that routinely performs them, during business hours, "
        "from familiar infrastructure.",
        "benign",
        [Stage("admin_change", "Routine administrative change", True, p_admin_change,
               "Change records by habitual administrators."),
         Stage("admin_logon", "Logon from familiar infrastructure", False, p_admin_logon,
               "Administrator logon from habitual IP.")],
        [c_burst_on_actor, c_suspicious_by_actor, c_external_logon_by_actor, c_nonhabitual_priv],
        [], ordered=False,
    ),
    Template(
        "benign_scheduled_job", "Scheduled / recurring job",
        "Activity that recurs at the same time on multiple days for the same account or host.",
        "benign",
        [Stage("periodic_activity", "Recurring activity at a consistent time of day", True, p_periodic,
               "The same activity on previous days.")],
        [c_external_transfer, c_suspicious_by_actor],
        [], ordered=False,
    ),
    Template(
        "benign_user_error", "User authentication error",
        "A small number of failed logons from the user's own device or address followed by success.",
        "benign",
        [Stage("few_failures", "<= 3 failures from familiar IP/device", True, p_few_failures,
               "Failed logons from habitual infrastructure."),
         Stage("recovery", "Successful logon shortly after", True, p_recovery,
               "A successful logon within 5 minutes.")],
        [c_burst_errors],
        [],
    ),
    Template(
        "data_quality_artifact", "Data-quality artifact (inconclusive)",
        "The anomalous picture is explained by duplicated, conflicting or low-quality records rather than by "
        "activity on the systems.",
        "data_quality",
        [Stage("low_quality", "Duplicated, conflicting or low-reliability records", True, p_low_quality,
               "Collector health and clock-synchronisation records.")],
        [c_reliable_anomaly],
        [], ordered=False,
    ),
]
TEMPLATE_BY_KEY = {t.key: t for t in TEMPLATES}


# ---------------------------------------------------------------------------
# Matching and scoring
# ---------------------------------------------------------------------------
@dataclass
class _Matched:
    template: Template
    stage_events: dict[str, list[tuple[Evidence, float]]]
    contra: list[tuple[Evidence, float, str]]
    anchor: str = ""
    contra_stage: dict[int, str] = field(default_factory=dict)  # event id -> targeted stage


MAX_THREADS = 3


def _actor(e: Evidence) -> str:
    if e.event_type == "login_failure" and _public(e.src_ip):
        return f"ip {e.src_ip}"
    if e.user:
        return f"user {e.user}"
    if e.device:
        return f"device {e.device}"
    return f"ip {e.src_ip}"


def _thread_keys(e: Evidence) -> set[str]:
    keys = set()
    if e.user:
        keys.add("user:" + e.user)
    if e.session_id:
        keys.add("session:" + e.session_id)
    for ip in (e.src_ip, e.dst_ip):
        if _public(ip):
            keys.add("pip:" + ip)
    if not e.user and e.device:
        keys.add("device:" + e.device)
    if created := _created_account(e):
        keys.add("user:" + created)
    return keys


def _thread(stage_hits: dict[str, list[tuple[Evidence, float]]], seed: list[Evidence]) -> dict[str, list]:
    """Keep only stage hits connected to the seed through the same account, session, public
    address, or (for records without an account) the same host as a thread member."""
    keys = set().union(*(_thread_keys(e) for e in seed))
    devices = {e.device for e in seed if e.device}
    members = {e.id for e in seed}
    for _ in range(3):
        grew = False
        for hits in stage_hits.values():
            for e, _ in hits:
                if e.id in members:
                    continue
                tk = _thread_keys(e)
                if tk & keys or (not e.user and e.device in devices):
                    members.add(e.id)
                    keys |= tk
                    if e.device:
                        devices.add(e.device)
                    grew = True
        if not grew:
            break
    return {k: [(e, s) for e, s in hits if e.id in members] for k, hits in stage_hits.items()}


def match_template(t: Template, ctx: AnalysisContext) -> list[_Matched]:
    """Match a template and split its candidate evidence into entity threads, one
    hypothesis instance per thread (e.g. one per targeted account)."""
    prior: Prior = {}
    for st in t.stages:
        hits = []
        for e in ctx.items:
            s = st.predicate(e, ctx, prior)
            if s:
                hits.append((e, float(s)))
        prior[st.key] = hits
    anchor_stage = next((st for st in t.stages if st.required), t.stages[0])
    anchors = prior[anchor_stage.key]
    if not anchors:
        return []
    if t.kind == "data_quality":
        return [_with_contradictions(t, ctx, prior, "all low-quality records")]
    groups: dict[str, list[tuple[Evidence, float]]] = defaultdict(list)
    for e, s in anchors:
        groups[f"source {e.src_ip}" if t.anchor_on == "source" else _actor(e)].append((e, s))
    ranked = sorted(groups.items(), key=lambda kv: -sum(ctx.weight(e) * s for e, s in kv[1]))[:MAX_THREADS]
    out = []
    for label, seed in ranked:
        hits = _thread(prior, [e for e, _ in seed])
        out.append(_with_contradictions(t, ctx, hits, label))
    return out


def _with_contradictions(t: Template, ctx: AnalysisContext, prior: Prior, anchor: str) -> _Matched:
    supporting_ids = {e.id for hits in prior.values() for e, _ in hits}
    support_entities = {v for hits in prior.values() for e, _ in hits for v in e.entity_keys().values()}
    contra = []
    contra_stage: dict[int, str] = {}
    if ctx.config.use_contradictions:
        for e in ctx.items:
            is_support = e.id in supporting_ids
            relevant = bool(support_entities & set(e.entity_keys().values()))
            for cp in t.contradictions:
                # Reinterpretations question the hypothesis' own supporting records; all other
                # counter-evidence must concern the same entities as the supporting records.
                if cp in REINTERPRETATIONS:
                    if not is_support:
                        continue
                elif is_support or not relevant:
                    continue
                res = cp(e, ctx, prior)
                if res:
                    s, why = res
                    contra.append((e, float(s), why))
                    target = next((k for k in STAGE_TARGETS.get(cp, ()) if k in prior), None)
                    if target:
                        contra_stage[e.id] = target
                    break
    return _Matched(t, prior, contra, anchor, contra_stage)


def _noisy_or(pairs: list[tuple[float, float]]) -> float:
    return 1.0 - math.prod(1.0 - Q * w * s for w, s in pairs)


def _temporal(m: _Matched, ctx: AnalysisContext) -> tuple[float, int, int]:
    if not m.template.ordered or not ctx.config.use_temporal:
        return 0.5, 0, 0
    matched = [(st, m.stage_events[st.key]) for st in m.template.stages if m.stage_events[st.key]]
    ok = total = 0
    for (_, A), (_, B) in zip(matched, matched[1:], strict=False):
        A2 = sorted(A, key=lambda x: -x[1])[:25]
        B2 = sorted(B, key=lambda x: -x[1])[:25]
        for a, _ in A2:
            for b, _ in B2:
                if a.ts is None or b.ts is None or a.id == b.id:
                    continue
                total += 1
                ok += a.ts <= b.ts + ctx.tolerance(a, b)
    return (ok / total if total else 0.5), ok, total


def _entity(m: _Matched, ctx: AnalysisContext) -> float:
    matched = [m.stage_events[st.key] for st in m.template.stages if m.stage_events[st.key]]
    if len(matched) < 2:
        return 0.5
    vals = []
    for A, B in zip(matched, matched[1:], strict=False):
        ka = {v for e, _ in A for v in e.entity_keys().values()}
        kb = {v for e, _ in B for v in e.entity_keys().values()}
        if ka & kb:
            vals.append(1.0)
        elif any((set(x.entity_keys().values()) & ka) and (set(x.entity_keys().values()) & kb) for x in ctx.items):
            vals.append(0.7)
        else:
            vals.append(0.0)
    return sum(vals) / len(vals)


def _logit(t: Template, f: dict[str, float], cfg: HypothesisConfig, matched_stages: int) -> float:
    b = cfg.beta
    z = b["intercept"] + cfg.priors.get(t.kind, 0.0)
    z += b["coverage"] * f["coverage"] + b["support"] * f["support"]
    z += b["temporal"] * f["temporal"] + b["entity"] * f["entity"]
    z += (b["anomaly"] * f["anomaly"] if t.kind == "malicious" else 0.0)
    z += b["explain"] * f["explain"]
    z -= b["contradiction"] * f["contradiction"] + b["missing"] * f["missing"]
    z -= b["min_stages"] * max(0, t.min_stages - matched_stages)
    return z


def _sigmoid(z: float) -> float:
    return 1.0 / (1.0 + math.exp(-z))


def _features(m: _Matched, ctx: AnalysisContext, keep: Callable[[Evidence], float] | None = None,
              temporal: float = 0.5, entity: float = 0.5) -> tuple[dict[str, float], int]:
    """Compute score features. ``keep(e)`` returns the evidential weight to use."""
    t = m.template
    wf = keep or ctx.weight
    if t.kind == "data_quality":
        wf = (lambda e: 1.0) if keep is None else keep
    req = [st for st in t.stages if st.required]
    opt = [st for st in t.stages if not st.required]
    req_hit = opt_hit = mis = 0
    stage_scores: list[float] = []
    matched_stages = 0
    support_w: dict[int, float] = {}
    # Stage-scoped counter-evidence (e.g. "transfer was blocked") weakens only an *optional*
    # stage it targets; against a required stage it counts against the whole hypothesis.
    optional_keys = {st.key for st in opt}
    scoped = {eid: sk for eid, sk in m.contra_stage.items() if sk in optional_keys}
    for st in t.stages:
        pairs = [(wf(e), s) for e, s in m.stage_events[st.key]]
        S = _noisy_or(pairs) if pairs else 0.0
        against = [(wf(e), s) for e, s, _ in m.contra if scoped.get(e.id) == st.key]
        if against:
            S *= 1.0 - _noisy_or(against)
        if S > MATCH_THRESHOLD:
            matched_stages += 1
            stage_scores.append(S)
            if st.required:
                req_hit += 1
            else:
                opt_hit += 1
            for e, s in m.stage_events[st.key]:
                support_w[e.id] = max(support_w.get(e.id, 0.0), wf(e) * s)
        elif st.required:
            mis += 1
            stage_scores.append(S)
    global_contra = [(wf(e), s) for e, s, _ in m.contra if e.id not in scoped]
    con = _noisy_or(global_contra) if global_contra else 0.0
    anoms = [ctx.by_id[i].anomaly_score for i in support_w if ctx.by_id.get(i) and ctx.by_id[i].anomaly_score is not None]
    anomalous = ctx.anomalous()
    total_w = sum(ctx.weight(e) for e in anomalous) or 1.0
    # strength-weighted: a record matched precisely (s = 1) is explained better than one
    # absorbed by a broad stage (e.g. "any later activity", s = 0.6)
    expl = sum(support_w.get(e.id, 0.0) for e in anomalous) / total_w
    f = {
        # coverage of the template's necessary conditions; optional stages are reported as
        # "completeness" but do not penalise a hypothesis (they are expected to be partly unobserved)
        "coverage": req_hit / max(1, len(req)),
        "completeness": opt_hit / len(opt) if opt else 1.0,
        "support": (sum(stage_scores) / len(stage_scores)) if stage_scores else 0.0,
        "missing": mis / max(1, len(req)),
        "contradiction": con, "temporal": temporal, "entity": entity,
        "anomaly": (sum(anoms) / len(anoms)) if anoms else 0.0, "explain": expl,
    }
    return f, matched_stages


def score_hypotheses(ctx: AnalysisContext, templates: list[Template] | None = None) -> list[HypothesisResult]:
    results: list[HypothesisResult] = []
    for t in templates or TEMPLATES:
        instances = []
        for m in match_template(t, ctx):
            if not any(m.stage_events[st.key] for st in t.stages if st.required):
                continue
            temporal, ok, total = _temporal(m, ctx)
            entity = _entity(m, ctx)
            f, matched_stages = _features(m, ctx, temporal=temporal, entity=entity)
            if f["coverage"] == 0:
                continue
            z = _logit(t, f, ctx.config, matched_stages)
            conf = _sigmoid(z)
            instances.append((conf, m, f, z, matched_stages, ok, total, temporal, entity))
        instances.sort(key=lambda x: -x[0])
        kept: list[set[int]] = []
        for i, (conf, m, f, z, ms, ok, total, temporal, entity) in enumerate(instances):
            if i > 0 and conf < 0.2:
                continue  # weak secondary threads are not reported
            ids = {e.id for hits in m.stage_events.values() for e, _ in hits}
            if any(len(ids & k) / max(1, len(ids | k)) >= 0.8 for k in kept):
                continue  # same evidence reached from a different anchor: report once
            kept.append(ids)
            lo, hi = _bootstrap(m, ctx, temporal, entity, conf)
            results.append(_build_result(t, m, ctx, f, z, conf, lo, hi, ms, ok, total))
    results.sort(key=lambda r: (-r.confidence, r.template_key))
    _apply_subsumption(results)
    total_c = sum(r.confidence for r in results) or 1.0
    for i, r in enumerate(results, start=1):
        r.rank = i
        r.relative_plausibility = round(r.confidence / total_c, 4)
    return results


EXPLAINED_CONFIDENCE = 0.5  # hypotheses below this do not count as an explanation


def unexplained_activity(ctx: AnalysisContext, hypotheses: list[HypothesisResult], limit: int = 25) -> dict[str, Any]:
    """Suspicious records that no reasonably plausible hypothesis accounts for, grouped by account or host.

    The templates cover known patterns only. This list makes their blind spots visible instead of letting the
    best-matching template stand for everything that was observed."""
    explained = {i for h in hypotheses if h.confidence >= EXPLAINED_CONFIDENCE for i in h.supporting}
    suspicious = [e for e in ctx.items if not e.is_duplicate and (e.is_anomaly or e.severity in ("high", "critical"))]
    rest = [e for e in suspicious if e.id not in explained]
    groups: dict[str, list[Evidence]] = defaultdict(list)
    for e in rest:
        groups[_actor(e)].append(e)
    ranked = sorted(groups.items(), key=lambda kv: (-sum(e.anomaly_score or 0.5 for e in kv[1]), kv[0]))
    return {
        "n_suspicious": len(suspicious), "n_unexplained": len(rest),
        "share": round(len(rest) / len(suspicious), 4) if suspicious else 0.0,
        "groups": [{"actor": actor, "n_events": len(evs), "event_types": sorted({e.event_type for e in evs}),
                    "event_ids": [e.id for e in sorted(evs, key=lambda e: (-(e.anomaly_score or 0), e.id))[:10]]}
                   for actor, evs in ranked[:limit]],
    }


SUBSUME_OVERLAP = 0.8      # share of A's supporting records that B also uses
SUBSUME_MARGIN = 0.10      # B's confidence may be at most this much lower than A's


def _subsumes(b: HypothesisResult, a: HypothesisResult) -> bool:
    """B subsumes A when B (same polarity) uses almost all of A's supporting evidence, explains more of
    the anomalous evidence, and is about as plausible — the more complete explanation is preferred."""
    if a.is_benign != b.is_benign or not a.supporting:
        return False
    overlap = len(set(a.supporting) & set(b.supporting)) / len(a.supporting)
    return (overlap >= SUBSUME_OVERLAP
            and b.score_components.get("explain", 0) > a.score_components.get("explain", 0) + 0.02
            and b.confidence >= a.confidence - SUBSUME_MARGIN)


def _apply_subsumption(results: list[HypothesisResult]) -> None:
    """Rank a more complete explanation above the hypotheses it contains (abductive subsumption).
    Confidences are unchanged; the component hypothesis is annotated."""
    for _ in range(len(results)):
        moved = False
        for i in range(len(results)):
            for j in range(i + 1, len(results)):
                a, b = results[i], results[j]
                if _subsumes(b, a) and not _subsumes(a, b):
                    results.insert(i, results.pop(j))
                    a.score_components["subsumed_by"] = f"{b.template_key}|{b.anchor}"
                    a.reasoning.append(f"Ranked below '{b.title}', which uses at least {SUBSUME_OVERLAP:.0%} of this "
                                       "hypothesis' supporting evidence and explains more of the anomalous evidence "
                                       "(subsumption).")
                    moved = True
                    break
            if moved:
                break
        if not moved:
            return


def _bootstrap(m: _Matched, ctx: AnalysisContext, temporal: float, entity: float, point: float) -> tuple[float, float]:
    B = ctx.config.bootstrap_samples
    if B <= 0:
        return point, point
    seed = int(hashlib.sha256((m.template.key + str(len(ctx.items))).encode()).hexdigest()[:8], 16)
    rng = np.random.default_rng(seed)
    involved = {e.id: e for st in m.stage_events.values() for e, _ in st}
    involved.update({e.id: e for e, _, _ in m.contra})
    ids = list(involved)
    if not ids:
        return point, point
    if m.template.kind == "data_quality" or not ctx.config.use_reliability:
        rel = np.array([0.0 if involved[i].is_duplicate and ctx.config.use_reliability and m.template.kind != "data_quality"
                        else 0.9 for i in ids])
    else:
        rel = np.array([ctx.reliability_of(involved[i]) * (0.0 if involved[i].is_duplicate else 1.0) for i in ids])
    samples = []
    for _ in range(B):
        mask = rng.random(len(ids)) < rel
        kept = {i for i, k in zip(ids, mask, strict=True) if k}
        f, ms = _features(m, ctx, keep=lambda e, kept=kept: 1.0 if e.id in kept else 0.0, temporal=temporal, entity=entity)
        samples.append(_sigmoid(_logit(m.template, f, ctx.config, ms)))
    return float(np.percentile(samples, 5)), float(np.percentile(samples, 95))


def _build_result(t: Template, m: _Matched, ctx: AnalysisContext, f: dict[str, float], z: float, conf: float,
                  lo: float, hi: float, matched_stages: int, ok: int, total: int) -> HypothesisResult:
    stages: list[StageMatch] = []
    supporting: dict[int, dict[str, Any]] = {}
    missing: list[dict[str, str]] = []
    reasoning: list[str] = []
    wf = ctx.weight if t.kind != "data_quality" else (lambda e: 1.0)
    for st in t.stages:
        hits = m.stage_events[st.key]
        S = _noisy_or([(wf(e), s) for e, s in hits]) if hits else 0.0
        stages.append(StageMatch(st.key, st.description, st.required, [e.id for e, _ in hits], round(S, 4)))
        if S > MATCH_THRESHOLD:
            top = sorted(hits, key=lambda x: -x[1] * wf(x[0]))[:3]
            reasoning.append(f"Stage '{st.key}' ({st.description}) supported by {len(hits)} event(s); strongest: "
                             + ", ".join(f"#{e.id} {e.event_type}" for e, _ in top) + f" (stage score {S:.2f}).")
            for e, s in hits:
                prev = supporting.get(e.id)
                w = round(wf(e) * s, 4)
                if not prev or prev["weight"] < w:
                    supporting[e.id] = {"stage": st.key, "weight": w, "strength": s,
                                        "explanation": f"Matches stage '{st.key}': {st.description}."}
        else:
            missing.append({"stage": st.key, "description": st.description, "required": st.required,
                            "hint": st.missing_hint})
            reasoning.append(f"Stage '{st.key}' not observed" + (" (required)." if st.required else " (optional)."))
    contradicting = {}
    optional = {st.key for st in t.stages if not st.required}
    for e, s, why in m.contra:
        stage = m.contra_stage.get(e.id)
        if stage in optional:
            why = f"{why} (weakens optional stage '{stage}' only)"
        contradicting[e.id] = {"weight": round(wf(e) * s, 4), "strength": s, "explanation": why}
        if len(contradicting) <= 3:
            reasoning.append(f"Contradiction: event #{e.id}: {why}")
    if len(m.contra) > 3:
        reasoning.append(f"... {len(m.contra) - 3} further contradicting records.")
    if t.kind == "malicious":
        srcs = {ctx.by_id[i].source for i in supporting if i in ctx.by_id}
        if "endpoint" not in srcs:
            missing.append({"stage": "corroboration", "description": "Endpoint corroboration", "required": False,
                            "hint": "No endpoint telemetry supports this hypothesis; host evidence would corroborate it."})
    if t.ordered:
        reasoning.append(f"Temporal consistency: {ok}/{total} cross-stage event pairs follow the template order"
                         + (" (tolerance widened for records with suspected clock skew)." if ctx.blamed_skew() else ".")
                         if total else "Temporal consistency not assessable (fewer than two matched stages).")
    reasoning.append(
        f"Score: logit {z:.2f} from coverage {f['coverage']:.2f}, support {f['support']:.2f}, temporal "
        f"{f['temporal']:.2f}, entity {f['entity']:.2f}, anomaly {f['anomaly']:.2f}, explanatory power "
        f"{f['explain']:.2f}, contradiction {f['contradiction']:.2f}, missing {f['missing']:.2f} "
        f"-> confidence {conf:.2f} (90% reliability-bootstrap interval {lo:.2f}-{hi:.2f})."
    )
    causal = causal_chain(t, m, ctx)
    comps = {k: round(v, 4) for k, v in f.items()}
    comps.update({"logit": round(z, 4), "matched_stages": matched_stages})
    probability = ctx.config.probability(t.kind, z)
    if probability is not None:
        comps["probability"] = round(probability, 4)
    return HypothesisResult(
        template_key=t.key, title=f"{t.title} ({m.anchor})" if m.anchor else t.title, anchor=m.anchor,
        description=t.description, is_benign=t.is_benign, mitre_techniques=t.mitre,
        confidence=round(conf, 4), ci_low=round(lo, 4), ci_high=round(hi, 4), uncertainty=round(hi - lo, 4),
        coverage=round(f["coverage"], 4), support=round(f["support"], 4), contradiction=round(f["contradiction"], 4),
        temporal_consistency=round(f["temporal"], 4), entity_consistency=round(f["entity"], 4),
        anomaly_support=round(f["anomaly"], 4), missing_required=round(f["missing"], 4), stages=stages,
        supporting=supporting, contradicting=contradicting, missing_evidence=missing, reasoning=reasoning,
        score_components=comps, causal_assessment=causal,
    )


def causal_chain(t: Template, m: _Matched, ctx: AnalysisContext) -> dict[str, Any]:
    """Grade the evidence linking consecutive matched stages (mechanistic > associational > temporal_only)."""
    order = {"mechanistic": 3, "associational": 2, "temporal_only": 1}
    matched = [(st.key, m.stage_events[st.key]) for st in t.stages if m.stage_events[st.key]]
    links = []
    for (ka, A), (kb, B) in zip(matched, matched[1:], strict=False):
        best = ("temporal_only", "No pair of events could be ordered.", {}, None, None)
        A2 = sorted(A, key=lambda x: -x[1])[:15]
        B2 = sorted(B, key=lambda x: -x[1])[:15]
        for a, _ in A2:
            for b, _ in B2:
                if a.ts is None or b.ts is None or a.id == b.id:
                    continue
                x, y = (a, b) if a.ts <= b.ts else (b, a)
                level, why, det = grade_link(x, y, ctx.association)
                if order[level] > order[best[0]] or best[3] is None:
                    best = (level, why, det, x.id, y.id)
                if level == "mechanistic":
                    break
            if best[0] == "mechanistic":
                break
        links.append({"from_stage": ka, "to_stage": kb, "level": best[0], "explanation": best[1],
                      "from_event": best[3], "to_event": best[4],
                      **({"association": best[2]["association"]} if "association" in best[2] else {})})
    counts = {lvl: sum(1 for x in links if x["level"] == lvl) for lvl in order}
    return {
        "links": links, "counts": counts,
        "statement": (f"{counts['mechanistic']} of {len(links)} stage transitions have a recorded mechanism, "
                      f"{counts['associational']} are supported only by observational association and "
                      f"{counts['temporal_only']} only by temporal order. No causal claim is made beyond "
                      "recorded mechanisms.") if links else "Single-stage hypothesis; no transitions to grade.",
    }


def build_probe(stage: Stage, anchor: Evidence | None, ts: datetime | None, probe_id: int) -> Evidence | None:
    """Create a clearly hypothetical observation for the counterfactual lab."""
    if stage.probe is None:
        return None
    p = dict(stage.probe)
    return Evidence(
        id=probe_id, timestamp=ts, event_type=p.pop("event_type"), source="hypothetical",
        user=anchor.user if anchor else None, device=anchor.device if anchor else None,
        src_ip=p.pop("src_ip", anchor.src_ip if anchor else None), message="HYPOTHETICAL observation (not observed)",
        timestamp_quality="exact", **p,
    )
