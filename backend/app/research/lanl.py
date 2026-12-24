"""Evaluation of the anomaly detector on the LANL "Comprehensive, Multi-Source
Cyber-Security Events" data set (A. D. Kent, 2015, doi:10.17021/1179829, CC0).

The data is not redistributed with this repository. Request a download token at
https://csr.lanl.gov/data/cyber1/ and stream ``auth.txt.gz`` through ``extract``
so only the selected days and users are kept on disk::

    curl -s https://csr.lanl.gov/data-fence/<token>/cyber1/auth.txt.gz | gunzip | \
        python -m app.research.lanl extract --redteam redteam.txt.gz --out lanl_days7-8.csv
    python -m app.research.lanl evaluate --data lanl_days7-8.csv --redteam redteam.txt.gz

Labels come only from ``redteam.txt`` (time, user, source computer, destination
computer); the feature extractor never sees them.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import json
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import numpy as np
import pandas as pd

from app.ml.anomaly_detector import AnomalyDetector, DetectorConfig
from app.ml.feature_extractor import extract_features
from app.ml.model_evaluation import classification_metrics

DAY = 86400
TRAIN_DAY, TEST_DAY = 7, 8
SAMPLE_PERCENT = 5
# The real timeframe is undisclosed; times are offsets from epoch 1.
ORIGIN = datetime(2015, 1, 5, tzinfo=UTC)
FIELDS = ["time", "src_user", "dst_user", "src_computer", "dst_computer", "auth_type", "logon_type",
          "orientation", "outcome"]


def load_redteam(path: Path) -> set[tuple[int, str, str, str]]:
    with gzip.open(path, "rt") as fh:
        return {(int(t), u, s, d) for t, u, s, d in csv.reader(fh)}


def sampled(user: str, percent: int = SAMPLE_PERCENT) -> bool:
    return int(hashlib.sha1(user.encode()).hexdigest(), 16) % 100 < percent


def extract(lines, redteam: set[tuple[int, str, str, str]], out: Path, first_day: int = TRAIN_DAY,
            last_day: int = TEST_DAY) -> dict:
    """Keep user-account events (``U*``) of red-team users plus a hash sample of other users."""
    rt_users = {u for _, u, _, _ in redteam}
    lo, hi = first_day * DAY, (last_day + 1) * DAY
    seen = kept = 0
    started = time.time()
    with out.open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(FIELDS)
        for line in lines:
            t = int(line.split(",", 1)[0])
            if t < lo:
                continue
            if t >= hi:
                break
            seen += 1
            row = line.rstrip("\n").split(",")
            user = row[1]
            if user.startswith("U") and (user in rt_users or sampled(user)):
                w.writerow(row)
                kept += 1
    return {"events_in_window": seen, "events_kept": kept, "seconds": round(time.time() - started, 1)}


def to_events(raw: pd.DataFrame) -> pd.DataFrame:
    """Map LANL authentication records onto the platform's normalized event frame."""
    logon = raw["orientation"].eq("LogOn")
    ok = raw["outcome"].eq("Success")
    event_type = np.select([logon & ok, logon & ~ok, raw["orientation"].eq("LogOff")],
                           ["login_success", "login_failure", "logout"], "authentication")
    return pd.DataFrame({
        "id": np.arange(len(raw)),
        "timestamp": pd.to_datetime(ORIGIN) + pd.to_timedelta(raw["time"], unit="s"),
        "event_type": event_type,
        "source": "windows_auth",
        "user": raw["src_user"].str.split("@").str[0],
        # Computers are de-identified names, not addresses: the source computer plays the role of the
        # client address and the destination computer the device being accessed.
        "src_ip": raw["src_computer"].replace("?", None),
        "dst_ip": None,
        "dst_port": None,
        "device": raw["dst_computer"].replace("?", None),
        "process": None,
        "message": raw["auth_type"] + " " + raw["logon_type"],
        "bytes_out": None,
        "outcome": raw["outcome"].str.lower(),
    })


def label(raw: pd.DataFrame, redteam: set[tuple[int, str, str, str]]) -> np.ndarray:
    keys = zip(raw["time"], raw["src_user"], raw["src_computer"], raw["dst_computer"], strict=True)
    return np.array([k in redteam for k in keys])


def ranking_metrics(y: np.ndarray, score: np.ndarray) -> dict:
    from sklearn.metrics import average_precision_score, roc_auc_score
    order = np.argsort(-score, kind="stable")
    out = {"roc_auc": round(float(roc_auc_score(y, score)), 4),
           "pr_auc": round(float(average_precision_score(y, score)), 4),
           "pr_auc_random": round(float(y.mean()), 6)}
    for k in (100, 1000, 10000):
        out[f"attacks_in_top_{k}"] = int(y[order[:k]].sum())
    return out


def evaluate(data: Path, redteam_path: Path, contamination: float = 0.05) -> dict:
    redteam = load_redteam(redteam_path)
    raw = pd.read_csv(data, dtype=str, keep_default_na=False)
    raw["time"] = raw["time"].astype(int)
    y_all = label(raw, redteam)
    started = time.time()
    feats = extract_features(to_events(raw)).sort_index()
    feature_seconds = time.time() - started
    day = (raw["time"].to_numpy() // DAY)
    train, test = day == TRAIN_DAY, day == TEST_DAY
    detector = AnomalyDetector(DetectorConfig(contamination=contamination)).fit(feats[train])
    scores = detector.score(feats[test])
    y = y_all[test]
    pred = np.asarray(scores.is_anomaly, dtype=bool)
    norm = np.asarray(scores.normalized, dtype=float)
    result = {
        "dataset": "LANL Comprehensive Multi-Source Cyber-Security Events (auth.txt, redteam.txt)",
        "setup": {"train_day": TRAIN_DAY, "test_day": TEST_DAY, "users": f"all red-team users + {SAMPLE_PERCENT}% hash sample",
                  "contamination": contamination, "feature_set": "full"},
        "counts": {"train_events": int(train.sum()), "train_attacks": int(y_all[train].sum()),
                   "test_events": int(test.sum()), "test_attacks": int(y.sum()),
                   "users": int(raw["src_user"].nunique()), "feature_seconds": round(feature_seconds, 1)},
        "isolation_forest": {**classification_metrics(y, pred, norm), **ranking_metrics(y, norm)},
        # Single-feature baselines: a first-seen user->computer pairing is a known strong signal on LANL.
        "baselines": {
            name: ranking_metrics(y, feats[test][name].to_numpy(dtype=float) + 1e-9 * np.arange(test.sum())[::-1])
            for name in ("user_device_rarity", "user_ip_rarity", "user_unique_devices_24h")
        },
    }
    rng = np.random.default_rng(0)
    result["baselines"]["random"] = ranking_metrics(y, rng.random(len(y)))
    return result


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="python -m app.research.lanl")
    sub = p.add_subparsers(dest="cmd", required=True)
    ex = sub.add_parser("extract", help="filter auth.txt lines from stdin")
    ex.add_argument("--redteam", type=Path, required=True)
    ex.add_argument("--out", type=Path, required=True)
    ev = sub.add_parser("evaluate")
    ev.add_argument("--data", type=Path, required=True)
    ev.add_argument("--redteam", type=Path, required=True)
    ev.add_argument("--contamination", type=float, default=0.05)
    ev.add_argument("--json", type=Path)
    a = p.parse_args(argv)
    if a.cmd == "extract":
        print(json.dumps(extract(sys.stdin, load_redteam(a.redteam), a.out)))
    else:
        res = evaluate(a.data, a.redteam, a.contamination)
        text = json.dumps(res, indent=2, default=str)
        if a.json:
            a.json.write_text(text)
        print(text)


if __name__ == "__main__":
    main()
