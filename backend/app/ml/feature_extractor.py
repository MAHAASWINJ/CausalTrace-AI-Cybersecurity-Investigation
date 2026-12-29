"""Behavioural feature extraction for anomaly detection.

Features are computed per event using *only past and present* context inside
the analysed event set (sliding windows keyed by user / IP / device), plus
dataset-level rarity statistics. Ground-truth label columns are never read.
"""
from __future__ import annotations

import math
from collections import Counter, defaultdict, deque
from collections.abc import Iterable
from typing import Any

import numpy as np
import pandas as pd

from app.engine.entities import is_private_ip
from app.ml.novelty import NOVELTY_FEATURES, VOLUME_FEATURES, novelty_features
from app.services.preprocessing_service import COMMON_PORTS, LOG_TAMPER, RECOVERY_INHIBIT, SUSPICIOUS_PROCESS

NUMERIC_FEATURES = [
    "hour_deviation", "off_hours", "user_fail_1h", "ip_fail_1h", "user_success_24h", "user_unique_ips_24h",
    "user_unique_devices_24h", "device_conn_1h", "device_proc_1h", "entity_rate_1h", "privilege_indicator",
    "port_rarity", "unusual_port", "bytes_out_log", "external_ip", "user_ip_rarity", "user_device_rarity",
    "suspicious_process", "timestamp_missing",
]
CATEGORICAL_FEATURES = ["event_type", "source"]

FEATURE_SETS: dict[str, tuple[list[str], list[str]]] = {
    # Default: the full model, with logons scored by relationship novelty instead (see novelty.py)
    "hybrid": (NUMERIC_FEATURES, CATEGORICAL_FEATURES),
    # Full behavioural + contextual model
    "full": (NUMERIC_FEATURES, CATEGORICAL_FEATURES),
    # Context-free per-event attributes only (ablation baseline)
    "basic": (["off_hours", "privilege_indicator", "unusual_port", "bytes_out_log", "external_ip",
               "suspicious_process", "timestamp_missing"], CATEGORICAL_FEATURES),
    # Behavioural windows only, no categorical encodings
    "behavioral": (NUMERIC_FEATURES, []),
}

FEATURE_DESCRIPTIONS = {
    "hour_deviation": "deviation (hours) from the user's typical activity hour",
    "off_hours": "activity outside 06:00-22:00 UTC or on a weekend",
    "user_fail_1h": "failed logins for this user in the preceding hour",
    "ip_fail_1h": "failed logins from this source IP in the preceding hour",
    "user_success_24h": "successful logins for this user in the preceding 24h",
    "user_unique_ips_24h": "distinct source IPs used by this user in 24h",
    "user_unique_devices_24h": "distinct devices used by this user in 24h",
    "device_conn_1h": "network connections from this device in the preceding hour",
    "device_proc_1h": "process executions on this device in the preceding hour",
    "entity_rate_1h": "events for this user/device in the preceding hour",
    "privilege_indicator": "privilege or account change indicator",
    "port_rarity": "rarity of the destination port in this dataset (-log frequency)",
    "unusual_port": "destination port outside the common-service list",
    "bytes_out_log": "log(1 + bytes sent)",
    "external_ip": "source or destination address is public",
    "user_ip_rarity": "rarity of this user/source-IP pairing",
    "user_device_rarity": "rarity of this user/device pairing",
    "suspicious_process": "process command line matches a living-off-the-land pattern",
    "timestamp_missing": "timestamp missing or unparseable",
    **NOVELTY_FEATURES,
    **VOLUME_FEATURES,
}

PRIV_PROCESSES = ("net.exe localgroup", "net1.exe", "sudo ", "runas", "whoami /priv", "add-localgroupmember")


def events_to_frame(events: Iterable[Any]) -> pd.DataFrame:
    """Accepts ORM SecurityEvent objects, engine Evidence objects or dicts."""
    rows = []
    for e in events:
        g = e.get if isinstance(e, dict) else (lambda k, _e=e: getattr(_e, k, None))
        rows.append({
            "id": g("id"),
            "timestamp": g("timestamp"),
            "event_type": g("event_type") or "other",
            "source": g("source") or "unknown",
            "user": g("user_name") if g("user_name") is not None else g("user"),
            "src_ip": g("src_ip"),
            "dst_ip": g("dst_ip"),
            "dst_port": g("dst_port"),
            "device": g("device"),
            "process": g("process"),
            "message": g("message"),
            "bytes_out": g("bytes_out"),
            "outcome": g("outcome"),
        })
    df = pd.DataFrame(rows)
    if df.empty:
        return df
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
    return df


def _window_count(times: np.ndarray, mask: np.ndarray, window: float) -> np.ndarray:
    cs = np.cumsum(mask.astype(np.int64))
    left = np.searchsorted(times, times - window, side="right")
    prev = np.where(left > 0, cs[np.maximum(left - 1, 0)], 0)
    return cs - prev


def _window_unique(times: np.ndarray, values: list[Any], window: float) -> np.ndarray:
    out = np.zeros(len(times))
    counts: Counter = Counter()
    q: deque = deque()
    for i, (t, v) in enumerate(zip(times, values, strict=True)):
        while q and q[0][0] <= t - window:
            _, old = q.popleft()
            if old is not None:
                counts[old] -= 1
                if counts[old] == 0:
                    del counts[old]
        if v is not None:
            counts[v] += 1
        q.append((t, v))
        out[i] = len(counts)
    return out


def _grouped(df: pd.DataFrame, key: str, fn) -> np.ndarray:
    out = np.zeros(len(df))
    valid = df[key].notna()
    for _, idx in df[valid].groupby(key, sort=False).indices.items():
        rows = df.index.values[valid.values][idx]
        out[rows] = fn(rows)
    return out


def extract_features(df: pd.DataFrame) -> pd.DataFrame:
    """Return a feature frame aligned with ``df`` (same order), indexed by event id."""
    if df.empty:
        return pd.DataFrame(columns=NUMERIC_FEATURES + CATEGORICAL_FEATURES + list(NOVELTY_FEATURES) + list(VOLUME_FEATURES))
    novelty = novelty_features(df)
    df = df.copy()
    df["timestamp_missing"] = df["timestamp"].isna().astype(float)
    # Missing timestamps are imputed with the previous known time (record order) for windowing only.
    df["_ts"] = df["timestamp"].ffill().bfill()
    if df["_ts"].isna().all():
        df["_ts"] = pd.Timestamp("1970-01-01", tz="UTC")
    order = np.argsort(df["_ts"].dt.tz_convert(None).to_numpy(), kind="stable")
    df = df.iloc[order].reset_index(drop=True)
    t = (df["_ts"] - pd.Timestamp("1970-01-01", tz="UTC")).dt.total_seconds().to_numpy()
    et = df["event_type"].astype(str)
    is_fail = (et == "login_failure").to_numpy()
    is_succ = (et == "login_success").to_numpy()
    is_conn = (et == "network_connection").to_numpy()
    is_proc = (et == "process_start").to_numpy()
    H, D = 3600.0, 86400.0

    feats = pd.DataFrame(index=df.index)
    hour = (df["_ts"].dt.hour + df["_ts"].dt.minute / 60.0).to_numpy()
    typical = df.assign(_h=hour).groupby("user")["_h"].median() if df["user"].notna().any() else pd.Series(dtype=float)
    th = df["user"].map(typical).to_numpy(dtype=float)
    diff = np.abs(hour - np.where(np.isnan(th), hour, th))
    feats["hour_deviation"] = np.minimum(diff, 24 - diff)
    weekend = (df["_ts"].dt.day_of_week >= 5).to_numpy()
    feats["off_hours"] = ((hour < 6) | (hour >= 22) | weekend).astype(float)

    def wc(key: str, mask: np.ndarray, window: float) -> np.ndarray:
        return _grouped(df, key, lambda rows: _window_count(t[rows], mask[rows], window))

    feats["user_fail_1h"] = wc("user", is_fail, H)
    feats["ip_fail_1h"] = wc("src_ip", is_fail, H)
    feats["user_success_24h"] = wc("user", is_succ, D)
    feats["user_unique_ips_24h"] = _grouped(df, "user", lambda r: _window_unique(t[r], list(df["src_ip"].values[r]), D))
    feats["user_unique_devices_24h"] = _grouped(df, "user", lambda r: _window_unique(t[r], list(df["device"].values[r]), D))
    feats["device_conn_1h"] = wc("device", is_conn, H)
    feats["device_proc_1h"] = wc("device", is_proc, H)
    ent = df["user"].fillna(df["device"])
    df["_entity"] = ent
    feats["entity_rate_1h"] = wc("_entity", np.ones(len(df), dtype=bool), H)

    # Only the file events themselves carry the count, so the volume does not mark unrelated events of the account.
    for name, kind in (("file_reads_1h", "file_access"), ("file_writes_1h", "file_modify")):
        of_kind = (et == kind).to_numpy()
        feats[name] = wc("_entity", of_kind, H) * of_kind

    text = (df["process"].fillna("") + " " + df["message"].fillna("")).str.lower()
    feats["privilege_indicator"] = (
        et.isin(["privilege_change", "account_change"]) | text.apply(lambda s: any(p in s for p in PRIV_PROCESSES))
    ).astype(float).to_numpy()
    ports = pd.to_numeric(df["dst_port"], errors="coerce")
    pc = ports.value_counts(normalize=True)
    feats["port_rarity"] = ports.map(lambda p: -math.log(pc.get(p, 1.0)) if pd.notna(p) else 0.0).astype(float).to_numpy()
    feats["unusual_port"] = ports.map(lambda p: float(pd.notna(p) and int(p) not in COMMON_PORTS)).astype(float).to_numpy()
    feats["bytes_out_log"] = np.log1p(pd.to_numeric(df["bytes_out"], errors="coerce").fillna(0).clip(lower=0)).to_numpy()
    feats["external_ip"] = [
        float(is_private_ip(s) is False or is_private_ip(d) is False) for s, d in zip(df["src_ip"], df["dst_ip"], strict=True)
    ]

    def pair_rarity(a: str, b: str) -> np.ndarray:
        both = df[a].notna() & df[b].notna()
        counts = defaultdict(int)
        for x, y in zip(df.loc[both, a], df.loc[both, b], strict=True):
            counts[(x, y)] += 1
        return np.array([1.0 / counts[(x, y)] if ok else 0.0 for x, y, ok in zip(df[a], df[b], both, strict=True)])

    feats["user_ip_rarity"] = pair_rarity("user", "src_ip")
    feats["user_device_rarity"] = pair_rarity("user", "device")
    feats["suspicious_process"] = text.apply(lambda s: float(bool(SUSPICIOUS_PROCESS.search(s)))).to_numpy()
    feats["sabotage_command"] = text.apply(
        lambda s: float(bool(RECOVERY_INHIBIT.search(s) or LOG_TAMPER.search(s)))).to_numpy()
    feats["timestamp_missing"] = df["timestamp_missing"].to_numpy()
    feats["event_type"] = et.to_numpy()
    feats["source"] = df["source"].astype(str).to_numpy()
    feats.index = df["id"].to_numpy()
    feats.index.name = "event_id"
    return feats.join(novelty)
