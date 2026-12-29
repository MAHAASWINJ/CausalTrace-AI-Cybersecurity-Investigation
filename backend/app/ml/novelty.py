"""Relationship novelty: how unusual is a logon given everything recorded *before* it?

An attacker who uses valid credentials produces logons that look normal one by one. What gives them away is
that the relationships are new: a computer from which many accounts suddenly appear for the first time, or an
account that reaches host after host it never used. For every authentication event this module counts, using
only the past,

* whether the account-address, account-device and address-device pairs were ever seen before, and
* how many such new pairs the address and the account produced in the preceding 24 hours,
* how many logons failed for the account and from the address in the preceding hour.

Each count is turned into a surprise ``-ln P(count >= observed)`` under the training data (beyond the largest
training count, a power-law tail with exponent ``TAIL_EXPONENT``), and the score is the sum of the surprises. No attack labels are used, and the parts of the sum are the explanation of the score.

A pair only counts as new once the account (or address) itself has been known for ``WARMUP_SECONDS``: at the
start of a recording everything is new.

The same surprise score covers the volume of file activity and commands that disable recovery or logging
(``VOLUME_FEATURES``). An Isolation Forest cannot see these: it only splits a feature between values that
occurred in training, and normal data contains no mass changes and no such commands.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

import numpy as np
import pandas as pd

AUTH_EVENTS = ("login_success", "login_failure")
WARMUP_SECONDS = 12 * 3600.0
DAY, HOUR = 86400.0, 3600.0
TAIL_EXPONENT = 2.0
SCALE = 5.0  # nats above the alert limit at which the normalized score has covered 63 % of the rest

NOVELTY_FEATURES = {
    "new_account": "account never seen before in the recording",
    "new_user_ip": "first logon of this user from this address",
    "new_user_device": "first logon of this user to this device",
    "new_ip_device": "first logon from this address to this device",
    "ip_new_users_24h": "users never seen before from this address, in 24h",
    "ip_new_devices_24h": "devices never reached before from this address, in 24h",
    "ip_new_user_device_24h": "new user/device pairings made from this address, in 24h",
    "user_new_devices_24h": "devices this user had never logged on to before, in 24h",
    "auth_user_fail_1h": "failed logons for this user in the preceding hour",
    "auth_ip_fail_1h": "failed logons from this address in the preceding hour",
}

VOLUME_FEATURES = {
    "file_reads_1h": "files read by this user/device in the preceding hour",
    "file_writes_1h": "files changed by this user/device in the preceding hour",
    "sabotage_command": "command disables recovery, logging or protection",
}
DESCRIPTIONS = {**NOVELTY_FEATURES, **VOLUME_FEATURES}


def _codes(values: pd.Series) -> np.ndarray:
    return pd.factorize(values)[0].astype(np.int64)  # missing values become -1


def _first_seen(t: np.ndarray, key: np.ndarray) -> np.ndarray:
    first = pd.Series(t).groupby(key).transform("min").to_numpy()
    return np.where(key >= 0, first, np.inf)


def _is_new_pair(a: np.ndarray, b: np.ndarray, t: np.ndarray, known_since: np.ndarray) -> np.ndarray:
    pair = np.where((a >= 0) & (b >= 0), a * (b.max(initial=0) + 1) + b, -1)
    return (pair >= 0) & ~pd.Series(pair).duplicated().to_numpy() & (t - known_since >= WARMUP_SECONDS)


def _recent(t: np.ndarray, key: np.ndarray, flag: np.ndarray, window: float) -> np.ndarray:
    """Flagged events with the same key within ``window`` seconds up to and including each event."""
    n = len(t)
    order = np.lexsort((np.arange(n), key))
    k, when = key[order], t[order] - t.min(initial=0)
    # one increasing axis over (key, time), so a single search finds every window
    span = when.max(initial=0) + window + 1
    left = np.searchsorted(k * span + when, k * span + when - window, side="right")
    left = np.maximum(left, np.searchsorted(k, k, side="left"))
    total = np.concatenate([[0], np.cumsum(flag[order].astype(np.int64))])
    out = np.zeros(n)
    out[order] = total[1:] - total[left]
    out[key < 0] = 0
    return out


def novelty_features(df: pd.DataFrame) -> pd.DataFrame:
    """Novelty counts for the events of ``df`` (columns as produced by ``events_to_frame``), indexed by event
    id. Events that are not logons, or have no time, are zero everywhere."""
    out = pd.DataFrame(0.0, index=pd.Index(df["id"].to_numpy(), name="event_id"), columns=list(NOVELTY_FEATURES))
    rows = np.flatnonzero((df["event_type"].isin(AUTH_EVENTS) & df["timestamp"].notna()).to_numpy())
    if not len(rows):
        return out
    seconds = (df["timestamp"].iloc[rows] - pd.Timestamp("1970-01-01", tz="UTC")).dt.total_seconds().to_numpy()
    order = np.argsort(seconds, kind="stable")
    rows, t = rows[order], seconds[order]
    auth = df.iloc[rows]
    user, ip, device = _codes(auth["user"]), _codes(auth["src_ip"]), _codes(auth["device"])
    failed = (auth["event_type"] == "login_failure").to_numpy()
    remote = (auth["src_ip"].astype(object) != auth["device"].astype(object)).to_numpy()
    user_since = _first_seen(t, user)
    user_ip = _is_new_pair(user, ip, t, user_since)
    user_device = _is_new_pair(user, device, t, user_since)
    ip_device = _is_new_pair(np.where(remote, ip, -1), device, t, _first_seen(t, ip))
    # Logons of an account (up to one day) that first appears once the recording has been running for a while
    appeared = np.where(user >= 0, user_since, -np.inf)
    new_account = (appeared - t[0] >= DAY) & (t - appeared < DAY)
    columns = {
        "new_account": new_account, "new_user_ip": user_ip, "new_user_device": user_device, "new_ip_device": ip_device,
        "ip_new_users_24h": _recent(t, ip, user_ip, DAY), "ip_new_devices_24h": _recent(t, ip, ip_device, DAY),
        "ip_new_user_device_24h": _recent(t, ip, user_device & remote, DAY),
        "user_new_devices_24h": _recent(t, user, user_device, DAY),
        "auth_user_fail_1h": _recent(t, user, failed, HOUR), "auth_ip_fail_1h": _recent(t, ip, failed, HOUR),
    }
    out.iloc[rows] = np.column_stack([np.asarray(columns[c], dtype=float) for c in NOVELTY_FEATURES])
    return out


@dataclass
class NoveltyModel:
    """Training counts per feature, kept as (value, share of training events with at least that value)."""

    tails: dict[str, tuple[np.ndarray, np.ndarray]] = field(default_factory=dict)
    n: int = 0
    threshold: float = float("inf")

    @classmethod
    def fit(cls, features: pd.DataFrame, alert_rate: float, columns: Iterable[str] = NOVELTY_FEATURES) -> NoveltyModel:
        m = cls(n=len(features))
        for c in columns:
            values, counts = np.unique(features[c].to_numpy(dtype=float), return_counts=True)
            at_least = counts[::-1].cumsum()[::-1]
            m.tails[c] = (values, (at_least + 1) / (m.n + 1))
        if m.n:
            s = m.score(features)
            # strictly above the training quantile, so that at most ``alert_rate`` of normal events alert
            m.threshold = float(np.quantile(s, 1 - alert_rate, method="higher"))
        return m

    def surprises(self, features: pd.DataFrame) -> pd.DataFrame:
        out = {}
        for c, (values, p) in self.tails.items():
            x = features[c].to_numpy(dtype=float)
            surprise = -np.log(np.append(p, 1.0 / (self.n + 1))[np.searchsorted(values, x, side="left")])
            largest = max(float(values[-1]), 1.0) if len(values) else 1.0
            out[c] = surprise + TAIL_EXPONENT * np.log(np.maximum(x / largest, 1.0))
        return pd.DataFrame(out, index=features.index)

    def score(self, features: pd.DataFrame) -> np.ndarray:
        return self.surprises(features).to_numpy().sum(axis=1)

    def normalize(self, score: np.ndarray, at_limit: float) -> np.ndarray:
        """Map scores to 0..1 with the alert limit at ``at_limit``."""
        limit = max(self.threshold, 1e-9)
        above = at_limit + (1 - at_limit) * (1 - np.exp(-np.maximum(score - limit, 0.0) / SCALE))
        return np.where(score > self.threshold, above, at_limit * np.minimum(score / limit, 1.0) * 0.999)

    def explain(self, features: pd.DataFrame, top_k: int = 5) -> list[list[dict[str, Any]]]:
        parts = self.surprises(features)
        rows = []
        for i in range(len(parts)):
            r = parts.iloc[i]
            rows.append([{"feature": f, "value": float(features[f].iloc[i]), "reference": 0.0,
                          "contribution": round(float(v), 5), "description": DESCRIPTIONS[f]}
                         for f, v in r.sort_values(ascending=False).head(top_k).items() if v > 0])
        return rows
