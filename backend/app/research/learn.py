"""Learn the scoring weights and the probability calibration of the hypothesis engine.

    python -m app.research.learn collect --seeds 301-312 --out cases-a.json     (can run in parallel parts)
    python -m app.research.learn fit cases-a.json cases-b.json

* **Weights.** Conditional logit: each training case offers its hypotheses as alternatives, and the weights
  maximise the likelihood that the true explanation is chosen (for normal activity: any benign one). A penalty
  pulls every weight towards its expert value, and no weight may change its sign, so little data cannot
  produce a rule that contradicts its meaning. Normal activity and attacks count equally, however many cases
  there are of each: a false alarm on ordinary work is as bad as a wrong explanation of an attack. The fitted
  weights are finally rescaled to the expert weights' largest possible score. That changes no ranking but keeps
  the confidence values from saturating at 1.
* **Calibration.** A logistic curve per kind of explanation maps the score to the probability that the
  hypothesis reads its own evidence correctly, i.e. that most of its supporting records really are malicious
  (or really are not). The curve is fitted on cases left out of the weight fit.

The training cases are synthetic. ``docs/research`` reports how both behave on other seeds and on real logs.
"""
from __future__ import annotations

import argparse
import json
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np
from scipy.optimize import minimize
from scipy.special import logsumexp

from app.engine.graph import expand_related
from app.engine.hypotheses import EXPERT_BETA, LEARNED_PATH, TEMPLATE_BY_KEY, HypothesisConfig
from app.engine.pipeline import ReconstructionConfig, reconstruct
from app.engine.profiles import build_profile
from app.engine.reliability import compute_reliability
from app.research.harness import load_scenario, train_detector
from app.research.synthetic import TRUE_HYPOTHESIS

TERMS = ["coverage", "support", "temporal", "entity", "anomaly", "explain", "contradiction", "missing", "min_stages"]
SIGN = {"contradiction": -1, "missing": -1, "min_stages": -1}
KINDS = ["malicious", "benign", "data_quality"]
N_SEED_EVENTS = 10


def instance(h: Any, malicious: Callable[[int], bool]) -> dict[str, Any]:
    """The features of one scored hypothesis, and how much of its evidence is really malicious."""
    t = TEMPLATE_BY_KEY[h.template_key]
    f = {k: h.score_components[k] for k in TERMS if k != "min_stages"}
    f["min_stages"] = max(0, t.min_stages - h.score_components["matched_stages"])
    if t.kind != "malicious":
        f["anomaly"] = 0.0
    return {"template": t.key, "kind": t.kind, "features": f,
            "malicious_share": sum(malicious(i) for i in h.supporting) / max(1, len(h.supporting))}


def collect(seeds: list[int], scenarios: list[str]) -> list[dict[str, Any]]:
    detector = train_detector()
    config = ReconstructionConfig(hypotheses=HypothesisConfig(bootstrap_samples=0, use_learned=False))
    cases = []
    for scenario in scenarios:
        for seed in seeds:
            L = load_scenario(scenario, seed, detector)
            profile = build_profile(L.evidence)
            rel = compute_reliability(L.evidence, context=L.evidence, profile=profile)
            start = sorted(L.evidence, key=lambda e: -(e.anomaly_score or 0))[:N_SEED_EVENTS]
            ids = set(expand_related(start, L.evidence, rel)) | {e.id for e in start}
            rec = reconstruct([e for e in L.evidence if e.id in ids], L.evidence, profile=profile, config=config)
            cases.append({"scenario": scenario, "seed": seed, "truth": TRUE_HYPOTHESIS[scenario],
                          "hypotheses": [instance(h, L.labels.__getitem__) for h in rec.hypotheses]})
    return cases


def is_true(case: dict[str, Any], h: dict[str, Any]) -> bool:
    if case["truth"] is None:
        return h["kind"] == "benign"
    return h["template"] == case["truth"] and h["malicious_share"] >= 0.5


def is_correct(h: dict[str, Any]) -> bool:
    return (h["malicious_share"] >= 0.5) == (h["kind"] == "malicious")


def _row(h: dict[str, Any]) -> np.ndarray:
    return np.array([SIGN.get(t, 1) * h["features"][t] for t in TERMS] + [float(h["kind"] == k) for k in KINDS[1:]])


def expert_vector() -> np.ndarray:
    priors = HypothesisConfig().priors
    return np.array([EXPERT_BETA[t] for t in TERMS] + [priors[k] - priors["malicious"] for k in KINDS[1:]])


def case_weights(cases: list[dict[str, Any]]) -> list[float]:
    """Half of the total weight for normal activity, half for attacks; the mean weight is 1."""
    n_normal = sum(c["truth"] is None for c in cases)
    n_attack = len(cases) - n_normal
    if not n_normal or not n_attack:
        return [1.0] * len(cases)
    return [len(cases) / 2 / (n_normal if c["truth"] is None else n_attack) for c in cases]


def fit_weights(cases: list[dict[str, Any]], penalty: float) -> np.ndarray:
    data = []
    for c, weight in zip(cases, case_weights(cases), strict=True):
        true = np.array([is_true(c, h) for h in c["hypotheses"]], dtype=bool)
        if true.any() and not true.all():
            data.append((np.stack([_row(h) for h in c["hypotheses"]]), true, weight))
    w0 = expert_vector()

    def loss(w: np.ndarray) -> tuple[float, np.ndarray]:
        total, grad = 0.5 * penalty * float(((w - w0) ** 2).sum()), penalty * (w - w0)
        for X, true, k in data:
            z = X @ w
            total += k * float(logsumexp(z) - logsumexp(z[true]))
            grad = grad + k * (X.T @ np.exp(z - logsumexp(z)) - X[true].T @ np.exp(z[true] - logsumexp(z[true])))
        return total, grad

    bounds = [(0.0, None)] * len(TERMS) + [(None, None)] * (len(KINDS) - 1)
    w = minimize(loss, w0, jac=True, method="L-BFGS-B", bounds=bounds).x
    gains = [t not in SIGN for t in TERMS] + [False] * (len(KINDS) - 1)
    return w * (w0[gains].sum() / w[gains].sum())


def top1(cases: list[dict[str, Any]], w: np.ndarray) -> float:
    """Share of attacks whose best-scoring hypothesis is the true one (before subsumption is applied)."""
    return _share_right([c for c in cases if c["truth"] is not None], w)


def _share_right(cases: list[dict[str, Any]], w: np.ndarray) -> float:
    hits = [is_true(c, max(c["hypotheses"], key=lambda h: float(_row(h) @ w))) for c in cases if c["hypotheses"]]
    return float(np.mean(hits)) if hits else 0.0


def balanced(cases: list[dict[str, Any]], w: np.ndarray) -> float:
    """Mean of the share of attacks explained correctly and the share of normal cases explained as benign."""
    return (top1(cases, w) + _share_right([c for c in cases if c["truth"] is None], w)) / 2


def fit_calibration(z: np.ndarray, y: np.ndarray) -> list[float]:
    """Platt scaling: slope (not negative) and offset, with Platt's smoothed targets."""
    n1, n0 = y.sum(), len(y) - y.sum()
    target = np.where(y, (n1 + 1) / (n1 + 2), 1 / (n0 + 2))

    def loss(p: np.ndarray) -> float:
        s = p[0] * z + p[1]
        return float(np.sum(np.logaddexp(0, s) - target * s) + 0.5 * (p[0] - 1) ** 2)

    return [float(x) for x in minimize(loss, [1.0, 0.0], method="L-BFGS-B", bounds=[(0.0, None), (None, None)]).x]


def fit(cases: list[dict[str, Any]]) -> dict[str, Any]:
    seeds = sorted({c["seed"] for c in cases})
    folds = [set(seeds[i::4]) for i in range(4)]
    trials = {}
    for penalty in (0.3, 1.0, 3.0, 10.0, 30.0):
        trials[penalty] = float(np.mean([
            balanced([c for c in cases if c["seed"] in f], fit_weights([c for c in cases if c["seed"] not in f], penalty))
            for f in folds]))
    # the strongest pull towards the expert weights that is as good as the best, within one case in a hundred
    penalty = max(p for p, s in trials.items() if s >= max(trials.values()) - 0.01)
    out_of_fold: dict[str, list[tuple[float, bool]]] = {k: [] for k in KINDS}
    for f in folds:
        w = fit_weights([c for c in cases if c["seed"] not in f], penalty)
        for c in (c for c in cases if c["seed"] in f):
            for h in c["hypotheses"]:
                out_of_fold[h["kind"]].append((float(_row(h) @ w), is_correct(h)))
    w = fit_weights(cases, penalty)
    curves = {k: fit_calibration(np.array([z for z, _ in p]), np.array([y for _, y in p])) for k, p in out_of_fold.items() if p}
    # The ranking does not determine the intercept. Put it where a malicious explanation is as likely right as wrong,
    # so that a confidence of 0.5 keeps that meaning.
    slope, offset = curves["malicious"]
    intercept = offset / slope if slope > 1e-6 else EXPERT_BETA["intercept"]
    return {
        "fitted_at": datetime.now(UTC).date().isoformat(), "training": "synthetic scenarios",
        "scenarios": sorted({c["scenario"] for c in cases}), "seeds": [seeds[0], seeds[-1]], "n_cases": len(cases),
        "penalty": penalty, "cross_validated_balanced_accuracy": {str(k): round(v, 4) for k, v in trials.items()},
        "expert_balanced_accuracy": round(balanced(cases, expert_vector()), 4),
        "beta": {"intercept": round(intercept, 4), **{t: round(float(v), 4) for t, v in zip(TERMS, w, strict=False)}},
        "priors": {"malicious": 0.0, **{k: round(float(v), 4) for k, v in zip(KINDS[1:], w[len(TERMS):], strict=True)}},
        "calibration": {k: [round(a, 4), round(b - a * intercept, 4)] for k, (a, b) in curves.items()},
    }


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="python -m app.research.learn", description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect")
    c.add_argument("--seeds", required=True, help="first-last")
    c.add_argument("--scenarios", default=",".join(TRUE_HYPOTHESIS))
    c.add_argument("--out", type=Path, required=True)
    f = sub.add_parser("fit")
    f.add_argument("cases", type=Path, nargs="+")
    f.add_argument("--out", type=Path, default=LEARNED_PATH)
    a = p.parse_args(argv)
    if a.cmd == "collect":
        first, last = map(int, a.seeds.split("-"))
        a.out.write_text(json.dumps(collect(list(range(first, last + 1)), a.scenarios.split(","))), encoding="utf-8")
    else:
        result = fit([c for path in a.cases for c in json.loads(path.read_text(encoding="utf-8"))])
        a.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
