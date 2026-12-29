"""Evaluation of the anomaly detectors and the hypothesis engine on the LANL "Comprehensive, Multi-Source
Cyber-Security Events" data set (A. D. Kent, 2015, doi:10.17021/1179829, CC0).

The data is not redistributed with this repository. Request a download token at
https://csr.lanl.gov/data/cyber1/ and stream ``auth.txt.gz`` through ``extract``
so only the selected days and users are kept on disk::

    curl -s https://csr.lanl.gov/data-fence/<token>/cyber1/auth.txt.gz | gunzip | \
        python -m app.research.lanl extract --redteam redteam.txt.gz --out lanl_days7-8.csv
    python -m app.research.lanl evaluate --data lanl_days7-8.csv --redteam redteam.txt.gz

Labels come only from ``redteam.txt`` (time, user, source computer, destination
computer) or an ``is_attack`` column derived from it; the detectors never see them.

What the numbers can and cannot show:

* The users are split in two by a hash of their name. The novelty detector was designed while looking at the
  *tuning* half; only the *held-out* half is an independent test.
* The extract keeps every red-team user but only a sample of the others, which makes attacks look more common
  than they are. The "fair" test therefore also samples the red-team users, over several random draws.
* All attacks on the test day come from one computer, i.e. from one campaign. Results say little about others.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import json
import sys
import time
from collections import Counter
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from app.engine.hypotheses import TEMPLATE_BY_KEY, HypothesisConfig
from app.engine.pipeline import ReconstructionConfig, reconstruct
from app.ml.anomaly_detector import AnomalyDetector, DetectorConfig
from app.ml.feature_extractor import extract_features
from app.ml.novelty import AUTH_EVENTS, WARMUP_SECONDS, NoveltyModel, novelty_features
from app.research.evaluation import calibration
from app.research.harness import to_evidence
from app.research.learn import fit_calibration

DAY = 86400
TRAIN_DAY, TEST_DAY = 7, 8
SAMPLE_PERCENT = 5
CASE_EVENTS = 150    # alerts taken into one investigation
MIN_CALIBRATION = 20  # judged explanations of one kind needed to fit a curve
MAX_HISTORY = 6000   # records of the involved accounts used as background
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


def load(data: Path, redteam_path: Path | None) -> tuple[pd.DataFrame, np.ndarray]:
    """The logons and their labels. ``data`` may be a CSV file or a folder holding one."""
    if data.is_dir():
        data = next(iter(sorted(data.glob("*.csv"))))
    raw = pd.read_csv(data, dtype={"time": np.int64} | {c: "category" for c in FIELDS[1:]}, keep_default_na=False)
    if redteam_path is not None:
        y = label(raw, load_redteam(redteam_path))
    elif "is_attack" in raw:
        y = raw["is_attack"].astype(str).str.lower().isin(("1", "true")).to_numpy()
    else:
        raise SystemExit("no labels: pass --redteam, or data with an is_attack column")
    for c in FIELDS[1:]:
        raw[c] = raw[c].astype(object)
    return raw[FIELDS], y


def is_tuning(user: str) -> bool:
    return int(hashlib.sha256(f"split:{user}".encode()).hexdigest(), 16) % 2 == 0


def alert_metrics(raw: pd.DataFrame, y: np.ndarray, score: np.ndarray, alert: np.ndarray) -> dict:
    """Per logon, and per alert group: the alerts of one source computer within one hour, i.e. what an analyst opens."""
    g = pd.DataFrame({"computer": raw["src_computer"].to_numpy()[alert], "hour": raw["time"].to_numpy()[alert] // 3600,
                      "attack": y[alert], "score": score[alert]}).groupby(["computer", "hour"]).agg(
        attack=("attack", "max"), score=("score", "max")).sort_values("score", ascending=False)
    return {"events": len(y), "attacks": int(y.sum()), "alerts": int(alert.sum()), "attacks_found": int(y[alert].sum()),
            "precision": round(float(y[alert].mean()), 4) if alert.any() else None,
            "recall": round(float(y[alert].sum() / max(1, y.sum())), 4),
            "alert_groups": len(g), "attack_groups": int(g["attack"].sum()),
            "attack_groups_in_top_10": int(g["attack"].head(10).sum()),
            **(ranking_metrics(y, score) if 0 < y.sum() < len(y) else {})}


def novelty_scores(ev: pd.DataFrame, seconds: np.ndarray, alert_rate: float) -> tuple[np.ndarray, float]:
    """Fit on the training day after the warm-up and score everything; returns scores and the alert limit."""
    feats = novelty_features(ev)
    auth = ev["event_type"].isin(AUTH_EVENTS).to_numpy()
    train = auth & (seconds // DAY == TRAIN_DAY) & (seconds > TRAIN_DAY * DAY + WARMUP_SECONDS)
    model = NoveltyModel.fit(feats[train], alert_rate)
    return np.where(auth, model.score(feats), 0.0), model.threshold


def evaluate(data: Path, redteam_path: Path | None = None, *, alert_rate: float = 0.0005, draws: int = 5,
             forest: bool = False, contamination: float = 0.05, cases: int = 60) -> dict:
    raw, y = load(data, redteam_path)
    ev = to_events(raw)
    seconds = raw["time"].to_numpy()
    test = seconds // DAY == TEST_DAY
    users = raw["src_user"].to_numpy()
    tuning = {u: is_tuning(u) for u in pd.unique(users)}
    heldout = ~np.fromiter((tuning[u] for u in users), bool, len(users))
    attackers = pd.unique(raw["src_computer"].to_numpy()[test & y])
    score, limit = novelty_scores(ev, seconds, alert_rate)
    alert = score > limit
    result: dict = {
        "dataset": "LANL Comprehensive Multi-Source Cyber-Security Events (auth.txt, redteam.txt)",
        "setup": {"train_day": TRAIN_DAY, "test_day": TEST_DAY, "users": f"all red-team users + {SAMPLE_PERCENT}% hash sample",
                  "alert_rate": alert_rate, "attack_source_computers_on_test_day": len(attackers)},
        "novelty": {name: alert_metrics(raw[m], y[m], score[m], alert[m])
                    for name, m in (("tuning_users", test & ~heldout), ("heldout_users", test & heldout))},
    }
    red = sorted(set(users[y]))
    fair = []
    for draw in range(draws):
        rng = np.random.default_rng(draw)
        candidates = [u for u in red if not tuning[u]]
        chosen = set(rng.choice(candidates, max(1, round(len(candidates) * SAMPLE_PERCENT / 100)), replace=False))
        dropped = set(red) - chosen
        keep = np.fromiter((u not in dropped for u in users), bool, len(users))
        s, lim = novelty_scores(ev[keep], seconds[keep], alert_rate)
        m = test[keep]
        fair.append(alert_metrics(raw[keep][m], y[keep][m], s[m], s[m] > lim))
    result["novelty_fair_sample"] = {"red_team_users_kept": max(1, round(len([u for u in red if not tuning[u]]) * SAMPLE_PERCENT / 100)),
                                     "draws": fair}
    # Calibration learned on synthetic cases, then a curve fitted on the tuning users' cases of the same site
    _, tuning_cases = evaluate_cases(raw, ev, y, score, limit, test & ~heldout, cases)
    site = {kind: fit_calibration(np.array([z for z, _ in p]), np.array([right for _, right in p], dtype=bool))
            for kind, p in tuning_cases.items() if len(p) >= MIN_CALIBRATION}
    result["hypotheses"], _ = evaluate_cases(raw, ev, y, score, limit, test & heldout, cases, site)
    if forest:
        feats = extract_features(ev).sort_index()
        det = AnomalyDetector(DetectorConfig(contamination=contamination, feature_set="full")).fit(
            feats[seconds // DAY == TRAIN_DAY])
        res = det.score(feats[test & heldout])
        result["isolation_forest_heldout_users"] = alert_metrics(
            raw[test & heldout], y[test & heldout], np.asarray(res.normalized, float), np.asarray(res.is_anomaly, bool))
    return result


def kind_of(h: Any) -> str:
    return TEMPLATE_BY_KEY[h.template_key].kind


def evaluate_cases(raw: pd.DataFrame, ev: pd.DataFrame, y: np.ndarray, score: np.ndarray, limit: float,
                   scope: np.ndarray, n_benign: int, site: dict | None = None) -> tuple[dict, dict]:
    """Open an investigation for each alert group like an analyst would, and see which explanation ranks first.

    The history is everything the involved accounts and the computer did. All attack groups are used, and the
    highest-scoring ``n_benign`` groups without any attack: the hardest false alarms. Also returns (score, right or
    wrong) per kind of explanation, from which a calibration for this site can be fitted."""
    alert = scope & (score > limit)
    computer, hour = raw["src_computer"].to_numpy(), raw["time"].to_numpy() // 3600
    users = raw["src_user"].to_numpy()
    groups = pd.DataFrame({"row": np.flatnonzero(alert), "c": computer[alert], "h": hour[alert], "y": y[alert],
                           "s": score[alert]}).groupby(["c", "h"]).agg(rows=("row", list), attack=("y", "max"), s=("s", "max"))
    groups = groups.sort_values("s", ascending=False)
    chosen = pd.concat([groups[groups.attack], groups[~groups.attack].head(n_benign)])
    by_user = pd.Series(np.arange(len(users))).groupby(users).indices
    by_computer = pd.Series(np.arange(len(users))).groupby(computer).indices
    detail, pairs, raw_pairs, site_pairs = [], [], [], []
    by_kind: dict[str, list[tuple[float, int]]] = {}
    config = HypothesisConfig(bootstrap_samples=0)
    local = replace(config, calibration={**config.calibration, **(site or {})}, use_learned=False)
    for (source, _), g in chosen.iterrows():
        start = g.rows[:CASE_EVENTS]
        t = raw["time"].to_numpy()
        involved = set(users[start])
        rows = np.unique(np.concatenate([by_user[u] for u in involved] + [by_computer[source]]))
        rows = rows[t[rows] <= t[start].max() + 3600]  # what was known an hour after the last alert
        if len(rows) > MAX_HISTORY:  # keep everything near the alerts and an even sample of the rest
            near = np.abs(t[rows] - t[start].mean()) <= 7200
            rest = rows[~near]
            rows = np.unique(np.concatenate([rows[near][-MAX_HISTORY // 2:], rest[:: len(rest) // (MAX_HISTORY // 2) + 1], start]))
        history = [to_evidence({**r, "timestamp": r["timestamp"].to_pydatetime(), "timestamp_quality": "exact", "severity": "info"},
                               float(min(1.0, score[i] / (2 * limit))), bool(score[i] > limit))
                   for i, r in zip(rows, ev.iloc[rows].astype(object).where(lambda d: d.notna(), None).to_dict("records"), strict=True)]
        picked = set(start)
        items = [e for e in history if e.id in picked]
        rec = reconstruct(items, history, config=ReconstructionConfig(hypotheses=config))
        top = rec.hypotheses[0] if rec.hypotheses else None
        detail.append({"attack": bool(g.attack), "top": top.template_key if top else None,
                       "malicious": bool(top and not top.is_benign),
                       "site_probability": local.probability(kind_of(top), top.score_components["logit"]) if top else 0.0})
        for h in rec.hypotheses:
            if h.supporting:
                right = int((np.mean([y[i] for i in h.supporting]) >= 0.5) == (not h.is_benign))
                pairs.append((h.score_components.get("probability", h.confidence), right))
                raw_pairs.append((h.confidence, right))
                site_pairs.append((local.probability(kind_of(h), h.score_components["logit"]), right))
                by_kind.setdefault(kind_of(h), []).append((h.score_components["logit"], right))
    attacks, others = [d for d in detail if d["attack"]], [d for d in detail if not d["attack"]]
    short = lambda c: {k: c[k] for k in ("n", "brier", "ece")} if c else {}  # noqa: E731
    likely = lambda ds: sum(d["malicious"] and d["site_probability"] >= 0.5 for d in ds)  # noqa: E731
    return {"attack_cases": len(attacks), "attack_cases_explained_as_malicious": sum(d["malicious"] for d in attacks),
            "attack_cases_malicious_at_50_percent_site_probability": likely(attacks),
            "attack_top_hypotheses": dict(Counter(str(d["top"]) for d in attacks)),
            "benign_cases": len(others), "benign_cases_explained_as_malicious": sum(d["malicious"] for d in others),
            "benign_cases_malicious_at_50_percent_site_probability": likely(others),
            "benign_top_hypotheses": dict(Counter(str(d["top"]) for d in others)),
            "calibrated_probability": short(calibration(pairs)), "confidence_score": short(calibration(raw_pairs)),
            "site_calibrated_probability": short(calibration(site_pairs))}, by_kind


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="python -m app.research.lanl")
    sub = p.add_subparsers(dest="cmd", required=True)
    ex = sub.add_parser("extract", help="filter auth.txt lines from stdin")
    ex.add_argument("--redteam", type=Path, required=True)
    ex.add_argument("--out", type=Path, required=True)
    ev = sub.add_parser("evaluate")
    ev.add_argument("--data", type=Path, required=True)
    ev.add_argument("--redteam", type=Path, help="not needed if the data has an is_attack column")
    ev.add_argument("--forest", action="store_true", help="also evaluate the Isolation Forest (several minutes)")
    ev.add_argument("--contamination", type=float, default=0.05)
    ev.add_argument("--json", type=Path)
    a = p.parse_args(argv)
    if a.cmd == "extract":
        print(json.dumps(extract(sys.stdin, load_redteam(a.redteam), a.out)))
    else:
        res = evaluate(a.data, a.redteam, forest=a.forest, contamination=a.contamination)
        text = json.dumps(res, indent=2, default=str)
        if a.json:
            a.json.write_text(text + "\n", encoding="utf-8")
        print(text)


if __name__ == "__main__":
    main()
