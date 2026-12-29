"""Reproducible research evaluation of CausalTrace against baseline methods.

Every number written by this module is computed here from generated data; nothing
is hard-coded. Seeds used for evaluation are disjoint from the development seed (7)
used while designing the scoring rules, from the validation seeds (201-210) and from those the weights and the
calibration were learned on (301-312).

Comparisons
-----------
Correlation / evidence selection (seeds = top-k anomaly-scored events):
  independent_anomaly   events flagged by the detector, no correlation
  time_window           seeds + every event within ±W of a seed
  entity_graph          seeds + events sharing any entity with the current set (±2 h, 2 hops)
  causaltrace           seeds + reliability-weighted correlation expansion (graph.expand_related)

Hypothesis ranking (on the CausalTrace evidence set):
  causaltrace           full scoring model
  expert_weights        the same model with the hand-set weights instead of the learned ones
  no_reliability / no_contradictions / no_temporal   ablations
  stage_count           naive baseline: rank templates by number of predicate-matching events

Retrieval: conventional query vs evidence-aware query expansion (top hypothesis techniques).
"""
from __future__ import annotations

import json
import math
import statistics
import time
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime
from itertools import combinations
from pathlib import Path
from typing import Any

from app.engine import counterfactual as cf
from app.engine.graph import GraphConfig, expand_related, pair_score
from app.engine.hypotheses import TEMPLATES, AnalysisContext, HypothesisConfig, learned_weights, match_template, score_hypotheses
from app.engine.pipeline import reconstruct
from app.engine.profiles import build_profile
from app.engine.reliability import compute_reliability, evidential_weight
from app.engine.types import Evidence
from app.research.harness import LabelledScenario, load_scenario, train_detector
from app.research.synthetic import TRUE_HYPOTHESIS

SCENARIOS = ["normal", "suspicious_auth", "multi_stage", "incomplete", "contradictory", "stolen_credentials", "ransomware",
             "persistence", "insider", "evasive"]
RANKERS = ["causaltrace", "expert_weights", "no_reliability", "no_contradictions", "no_temporal", "stage_count"]
EVAL_SEEDS = list(range(401, 411))
N_SEEDS_EVENTS = 10
TIME_WINDOW = 600.0


# ---------------------------------------------------------------- selection methods
def select_time_window(seeds: list[Evidence], pool: list[Evidence], window: float = TIME_WINDOW) -> set[int]:
    ts = [s.ts for s in seeds if s.ts is not None]
    return {e.id for e in pool if e.ts is not None and any(abs(e.ts - t) <= window for t in ts)} | {s.id for s in seeds}


def select_entity_graph(seeds: list[Evidence], pool: list[Evidence], window: float = 7200.0, hops: int = 2) -> set[int]:
    by_key: dict[str, list[Evidence]] = defaultdict(list)
    for e in pool:
        for v in set(e.entity_keys().values()):
            by_key[v].append(e)
    current = {s.id: s for s in seeds}
    frontier = list(seeds)
    for _ in range(hops):
        nxt = []
        for s in frontier:
            for v in set(s.entity_keys().values()):
                for c in by_key[v]:
                    if c.id not in current and c.ts is not None and s.ts is not None and abs(c.ts - s.ts) <= window:
                        current[c.id] = c
                        nxt.append(c)
        frontier = nxt
    return set(current)


def pairs_for(method: str, items: list[Evidence], rel) -> set[tuple[int, int]]:
    """Pairs each method asserts are related, among the events it selected."""
    out = set()
    if method == "independent_anomaly":
        return out
    cfg = GraphConfig()
    evs = sorted((e for e in items if e.ts is not None), key=lambda e: e.ts)
    for a, b in combinations(evs, 2):
        if abs(b.ts - a.ts) > 7200:
            continue
        if method == "time_window":
            if abs(b.ts - a.ts) <= TIME_WINDOW:
                out.add((min(a.id, b.id), max(a.id, b.id)))
        elif method == "entity_graph":
            if set(a.entity_keys().values()) & set(b.entity_keys().values()):
                out.add((min(a.id, b.id), max(a.id, b.id)))
        else:
            ps = pair_score(a, b, evidential_weight(rel.get(a.id)), evidential_weight(rel.get(b.id)), cfg)
            if ps and ps.confidence >= cfg.min_confidence:
                out.add((min(a.id, b.id), max(a.id, b.id)))
    return out


def prf(tp: int, fp: int, fn: int) -> dict[str, float | None]:
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    f = 2 * p * r / (p + r) if p and r else (0.0 if p is not None and r is not None else None)
    return {"precision": p, "recall": r, "f1": f}


# ---------------------------------------------------------------- ranking helpers
def stage_count_ranking(ctx: AnalysisContext) -> list[str]:
    counts = {}
    for t in TEMPLATES:
        hits = sum(len(v) for m in match_template(t, ctx) for v in m.stage_events.values())
        if hits:
            counts[t.key] = hits
    return sorted(counts, key=lambda k: -counts[k])


def rank_of(keys: list[str], truth: str | None) -> int | None:
    if truth is None:
        return None
    return keys.index(truth) + 1 if truth in keys else None


# ---------------------------------------------------------------- main loop
def evaluate(seeds: list[int] | None = None, scenarios: list[str] | None = None, *, detector_seed: int = 1000,
             counterfactual_events: int = 5, progress: bool = True, processes: int = 1) -> dict[str, Any]:
    seeds = seeds or EVAL_SEEDS
    scenarios = scenarios or SCENARIOS
    t_start = time.perf_counter()
    args = {"detector_seed": detector_seed, "counterfactual_events": counterfactual_events, "progress": progress}
    if processes > 1 and len(seeds) > 1:
        with ProcessPoolExecutor(processes) as pool:
            parts = [f.result() for f in [pool.submit(collect, seeds[i::processes], scenarios, **args) for i in range(processes)]]
        rows = {k: [x for p in parts for x in p[k]] for k in parts[0]}
    else:
        rows = collect(seeds, scenarios, **args)
    latency = rows["latency"]
    return {
        "meta": {
            "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "scenarios": scenarios, "seeds": seeds, "detector_seed": detector_seed, "development_seeds": [7, 8, 9],
            "learning_seeds": learned_weights().get("seeds"),
            "n_seed_events": N_SEEDS_EVENTS, "time_window_seconds": TIME_WINDOW,
            "runtime_seconds": round(time.perf_counter() - t_start, 1),
            "note": "Synthetic data generated by this project; see limitations in docs/research/README.md.",
        },
        "selection": summarize_selection(rows["selection"]),
        "ranking": summarize_ranking(rows["ranking"]),
        "calibration": {k: calibration([tuple(x[1:]) for x in rows["calibration"] if x[0] == k])
                        for k in dict.fromkeys(x[0] for x in rows["calibration"])},
        "counterfactual": summarize_cf(rows["counterfactual"]),
        "retrieval": retrieval_eval(rows["retrieval"]),
        "latency_ms": {"mean": round(statistics.mean(latency), 1), "median": round(statistics.median(latency), 1),
                       "p95": round(sorted(latency)[int(0.95 * (len(latency) - 1))], 1), "n": len(latency)},
        "raw": {k: rows[k] for k in ("selection", "ranking", "counterfactual")},
    }


def collect(seeds: list[int], scenarios: list[str], *, detector_seed: int, counterfactual_events: int,
            progress: bool) -> dict[str, list]:
    """Run every method on every scenario and seed; returns raw rows, so that parts can run in parallel."""
    detector = train_detector(seed=detector_seed)
    sel_rows: list[dict] = []
    rank_rows: list[dict] = []
    calib: list[tuple[str, float, int]] = []
    cf_rows: list[dict] = []
    latency: list[float] = []
    retrieval_cases: list[dict] = []

    for scenario in scenarios:
        for seed in seeds:
            L: LabelledScenario = load_scenario(scenario, seed, detector)
            ev = L.evidence
            labels = L.labels
            mal = {i for i, m in labels.items() if m}
            seeds_ev = sorted(ev, key=lambda e: -(e.anomaly_score or 0))[:N_SEEDS_EVENTS]
            profile = build_profile(ev)
            rel_all = compute_reliability(ev, context=ev, profile=profile)

            t0 = time.perf_counter()
            ct_added = expand_related(seeds_ev, ev, rel_all)
            selections = {
                "independent_anomaly": {e.id for e in ev if e.is_anomaly},
                "time_window": select_time_window(seeds_ev, ev),
                "entity_graph": select_entity_graph(seeds_ev, ev),
                "causaltrace": {s.id for s in seeds_ev} | set(ct_added),
            }
            items = [e for e in ev if e.id in selections["causaltrace"]]
            rec = reconstruct(items, ev, profile=profile)
            latency.append((time.perf_counter() - t0) * 1000)

            true_pairs_all = {(min(a, b), max(a, b)) for a, b in combinations(sorted(mal), 2)
                              if L.incident_of[a] == L.incident_of[b]}
            by_id = {e.id: e for e in ev}
            for method, sel in selections.items():
                tp, fp = len(sel & mal), len(sel - mal)
                fn = len(mal - sel)
                benign_total = len(ev) - len(mal)
                sel_items = [by_id[i] for i in sel]
                pairs = pairs_for(method, sel_items, rel_all) if len(sel_items) <= 1500 else set()
                ptp = len(pairs & true_pairs_all)
                sel_rows.append({
                    "scenario": scenario, "seed": seed, "method": method, "selected": len(sel),
                    "event": prf(tp, fp, fn), "fpr": fp / benign_total if benign_total else 0.0,
                    "pairs": prf(ptp, len(pairs) - ptp, len(true_pairs_all) - ptp) if method != "independent_anomaly"
                    else {"precision": None, "recall": None, "f1": None},
                    "n_true_pairs": len(true_pairs_all),
                })

            truth = TRUE_HYPOTHESIS.get(scenario)
            variants = {
                "causaltrace": HypothesisConfig(bootstrap_samples=40),
                "expert_weights": HypothesisConfig(bootstrap_samples=0, use_learned=False),
                "no_reliability": HypothesisConfig(use_reliability=False, bootstrap_samples=0),
                "no_contradictions": HypothesisConfig(use_contradictions=False, bootstrap_samples=0),
                "no_temporal": HypothesisConfig(use_temporal=False, bootstrap_samples=0),
            }
            for vname, hcfg in variants.items():
                hyps = rec.hypotheses if vname == "causaltrace" else score_hypotheses(rec.context(config=hcfg))
                keys = list(dict.fromkeys(h.template_key for h in hyps))
                top = hyps[0] if hyps else None
                row = {"scenario": scenario, "seed": seed, "ranker": vname, "truth": truth,
                       "rank": rank_of(keys, truth), "top": top.template_key if top else None,
                       "top_is_benign": top.is_benign if top else None,
                       "top_confidence": top.confidence if top else None}
                if vname == "causaltrace" and top is not None:
                    sup = set(top.supporting)
                    inc_events = mal & set(labels)
                    row["support_precision"] = len(sup & mal) / len(sup) if sup else None
                    row["evidence_coverage"] = len(sup & inc_events) / len(inc_events) if inc_events else None
                if vname in ("causaltrace", "expert_weights"):
                    for h in hyps:
                        s = set(h.supporting)
                        if not s:
                            continue
                        frac_mal = len(s & mal) / len(s)
                        correct = int((not h.is_benign and frac_mal >= 0.5) or (h.is_benign and frac_mal < 0.5))
                        if vname == "causaltrace":
                            calib.append(("calibrated probability", h.score_components.get("probability", h.confidence), correct))
                            calib.append(("confidence score", h.confidence, correct))
                        else:
                            calib.append(("confidence score, hand-set weights", h.confidence, correct))
                rank_rows.append(row)
            ctx_plain = rec.context(config=HypothesisConfig(bootstrap_samples=0))
            sc_keys = stage_count_ranking(ctx_plain)
            rank_rows.append({"scenario": scenario, "seed": seed, "ranker": "stage_count", "truth": truth,
                              "rank": rank_of(sc_keys, truth), "top": sc_keys[0] if sc_keys else None,
                              "top_is_benign": (sc_keys[0].startswith("benign") or sc_keys[0] == "data_quality_artifact")
                              if sc_keys else None, "top_confidence": None})

            # counterfactual faithfulness: removing influential vs unrelated evidence
            if counterfactual_events and rec.hypotheses:
                base = score_hypotheses(ctx_plain)
                if base:
                    top = base[0]
                    key = f"{top.template_key}|{top.anchor}"
                    imp = cf.evidence_importance(ctx_plain, base, max_events=20)
                    infl = [r["event_id"] for r in imp["events"] if r["role"] == "supporting"][:counterfactual_events]
                    unrelated = [e.id for e in items if e.id not in top.supporting and e.id not in top.contradicting]
                    unrelated = unrelated[:counterfactual_events]

                    def delta(ids: list[int], key: str = key, base=base, ctx=ctx_plain) -> float:
                        rows = cf.exclusion(ctx, base, event_ids=ids)["comparison"]["rows"]
                        r = next((x for x in rows if x["key"] == key), None)
                        return ((r["confidence_after"] or 0.0) - r["confidence_before"]) if r else 0.0

                    cf_rows.append({"scenario": scenario, "seed": seed, "delta_influential": delta(infl) if infl else 0.0,
                                    "delta_unrelated": delta(unrelated) if unrelated else 0.0,
                                    "influential_precision": sum(labels[i] for i in infl) / len(infl) if infl and truth else None})

            if truth and rec.hypotheses:
                top = rec.hypotheses[0]
                retrieval_cases.append({"scenario": scenario, "seed": seed, "truth": truth,
                                        "expansion": " ".join(t["name"] for t in top.mitre_techniques[:4]) + " " + top.title})
            if progress:
                print(f"  {scenario:16s} seed {seed}: {len(items)} events, top={rec.hypotheses[0].template_key if rec.hypotheses else '-'}")

    return {"selection": sel_rows, "ranking": rank_rows, "calibration": calib, "counterfactual": cf_rows,
            "latency": latency, "retrieval": retrieval_cases}


def _mean(xs: list[float | None]) -> float | None:
    v = [x for x in xs if x is not None]
    return round(statistics.mean(v), 4) if v else None


def summarize_selection(rows: list[dict]) -> dict:
    out: dict = {}
    for scope in ["all_malicious"] + SCENARIOS:
        sub = [r for r in rows if (scope == "all_malicious" and r["scenario"] != "normal") or r["scenario"] == scope]
        if not sub:
            continue
        out[scope] = {}
        for m in ["independent_anomaly", "time_window", "entity_graph", "causaltrace"]:
            mr = [r for r in sub if r["method"] == m]
            out[scope][m] = {
                "event_precision": _mean([r["event"]["precision"] for r in mr]),
                "event_recall": _mean([r["event"]["recall"] for r in mr]),
                "event_f1": _mean([r["event"]["f1"] for r in mr]),
                "pair_precision": _mean([r["pairs"]["precision"] for r in mr]),
                "pair_recall": _mean([r["pairs"]["recall"] for r in mr]),
                "false_positive_rate": _mean([r["fpr"] for r in mr]),
                "mean_selected": _mean([r["selected"] for r in mr]),
            }
    return out


def summarize_ranking(rows: list[dict]) -> dict:
    out: dict = {}
    for r_name in RANKERS:
        rr = [r for r in rows if r["ranker"] == r_name]
        mal = [r for r in rr if r["truth"]]
        normal = [r for r in rr if not r["truth"]]
        out[r_name] = {
            "mrr": _mean([1 / r["rank"] if r["rank"] else 0.0 for r in mal]),
            "top1_accuracy": _mean([1.0 if r["rank"] == 1 else 0.0 for r in mal]),
            "normal_top_benign_rate": _mean([1.0 if r["top_is_benign"] else 0.0 for r in normal]),
            "per_scenario_top1": {s: _mean([1.0 if r["rank"] == 1 else 0.0 for r in mal if r["scenario"] == s])
                                  for s in SCENARIOS if s != "normal"},
        }
        if r_name == "causaltrace":
            out[r_name]["evidence_coverage"] = _mean([r.get("evidence_coverage") for r in mal])
            out[r_name]["support_precision"] = _mean([r.get("support_precision") for r in mal])
            out[r_name]["normal_false_incident_rate"] = _mean(
                [1.0 if (not r["top_is_benign"] and (r["top_confidence"] or 0) >= 0.5) else 0.0 for r in normal])
    return out


def calibration(pairs: list[tuple[float, int]], bins: int = 10) -> dict:
    if not pairs:
        return {}
    brier = sum((p - y) ** 2 for p, y in pairs) / len(pairs)
    ece = 0.0
    table = []
    for b in range(bins):
        lo, hi = b / bins, (b + 1) / bins
        sub = [(p, y) for p, y in pairs if lo <= p < hi or (b == bins - 1 and p == 1.0)]
        if not sub:
            continue
        conf = sum(p for p, _ in sub) / len(sub)
        acc = sum(y for _, y in sub) / len(sub)
        ece += len(sub) / len(pairs) * abs(conf - acc)
        table.append({"bin": f"{lo:.1f}-{hi:.1f}", "n": len(sub), "mean_confidence": round(conf, 4), "accuracy": round(acc, 4)})
    return {"n": len(pairs), "brier": round(brier, 4), "ece": round(ece, 4), "bins": table,
            "definition": "A hypothesis is counted correct when its polarity (malicious/benign) matches the "
                          "majority ground-truth label of its supporting events."}


def summarize_cf(rows: list[dict]) -> dict:
    if not rows:
        return {}
    di = [r["delta_influential"] for r in rows]
    du = [r["delta_unrelated"] for r in rows]
    return {"n": len(rows), "mean_delta_removing_influential": round(statistics.mean(di), 4),
            "mean_delta_removing_unrelated": round(statistics.mean(du), 4),
            "influential_more_impactful_rate": round(sum(1 for a, b in zip(di, du, strict=True) if a < b) / len(rows), 4),
            "influential_evidence_precision": _mean([r["influential_precision"] for r in rows])}


# ---------------------------------------------------------------- retrieval
TECHNIQUE_DOCS = {
    "credential_compromise": {"T1110-brute-force", "T1078-valid-accounts"},
    "multi_stage_intrusion": {"T1110-brute-force", "T1078-valid-accounts", "T1059.001-powershell",
                              "T1068-T1098-privilege-escalation", "T1021-remote-services",
                              "T1048-T1041-T1039-exfiltration"},
    "stolen_credentials": {"T1550-T1021-stolen-credentials", "T1078-valid-accounts", "T1021-remote-services"},
    "ransomware": {"T1486-T1490-ransomware"},
    "account_persistence": {"T1136-T1098-account-persistence", "T1068-T1098-privilege-escalation"},
    "insider_data_theft": {"T1052-T1567-T1074-insider-theft", "T1048-T1041-T1039-exfiltration"},
    "defense_evasion": {"T1070-T1562-defense-evasion"},
}
# Written before the semantic model was first tried on them; none shares its key term with the document.
PARAPHRASED_QUERIES = [
    ("somebody keeps trying different passwords until one fits", {"T1110-brute-force"}),
    ("intruder hopping from one server to the next with admin shares", {"T1021-remote-services"}),
    ("how do criminals smuggle company files out over the internet", {"T1048-T1041-T1039-exfiltration"}),
    ("obfuscated script launched from the shell", {"T1059.001-powershell"}),
    ("an ordinary employee suddenly has superuser rights", {"T1068-T1098-privilege-escalation"}),
    ("all documents became unreadable and a payment is demanded", {"T1486-T1490-ransomware"}),
    ("somebody wiped the audit trail", {"T1070-T1562-defense-evasion"}),
    ("leaver copies the customer list to a thumb drive", {"T1052-T1567-T1074-insider-theft"}),
    ("unknown user appeared in the directory overnight", {"T1136-T1098-account-persistence"}),
    ("signing in with somebody else's hash without a password", {"T1550-T1021-stolen-credentials"}),
    ("staff member logs in while on holiday abroad", {"new-sign-in-location"}),
    ("steps to take after a security breach was found", {"sp800-61-incident-handling"}),
]
ANALYST_QUERIES = [
    ("Which ATT&CK techniques are relevant to this incident?", None),
    ("What remediation actions are recommended?", None),
    ("how do I detect password spraying across many accounts", {"T1110-brute-force"}),
    ("signs of lateral movement with RDP or SMB logons", {"T1021-remote-services"}),
    ("rclone large outbound transfer to cloud storage", {"T1048-T1041-T1039-exfiltration"}),
    ("encoded powershell command line detection", {"T1059.001-powershell"}),
    ("user added to local administrators group", {"T1068-T1098-privilege-escalation"}),
    ("clock drift and duplicate log records reduce evidence quality", {"sp800-92-log-management"}),
]


def retrieval_eval(cases: list[dict], k: int = 3) -> dict:
    """Compare the query forms with each available embedding model, scored exactly like the application does."""
    from langchain_text_splitters import RecursiveCharacterTextSplitter

    from app.core.config import get_settings
    from app.rag.embeddings import HashingEmbedder, OnnxEmbedder, cosine, keyword_tokens, onnx_model_present
    from app.services.knowledge_service import parse_front_matter
    from app.services.rag_service import BM25_SATURATION, bm25_scores, needs_context_expansion

    splitter = RecursiveCharacterTextSplitter(chunk_size=900, chunk_overlap=120, separators=["\n## ", "\n### ", "\n\n", "\n", ". ", " "])
    chunks = []
    for p in sorted(get_settings().knowledge_dir.rglob("*.md")):
        if p.name.lower() != "readme.md":
            meta, body = parse_front_matter(p.read_text(encoding="utf-8"))
            title = meta.get("title", p.stem)
            chunks += [(p.stem, f"{title}\n{c}", keyword_tokens(f"{title} {c}")) for c in splitter.split_text(body)]
    models = [("hashing", HashingEmbedder(384), 0.3)] + ([("semantic", OnnxEmbedder(), 0.7)] if onnx_model_present() else [])
    out: dict[str, Any] = {}
    for model, emb, weight in models:
        vectors = emb.embed([text for _, text, _ in chunks])
        cache: dict[str, list[str]] = {}

        def search(q: str, emb=emb, weight=weight, vectors=vectors, cache=cache) -> list[str]:
            if q not in cache:
                qv = emb.embed([q])[0]
                bm = bm25_scores(keyword_tokens(q), [toks for *_, toks in chunks])
                scored = sorted(((weight * max(0.0, cosine(qv, v)) + (1 - weight) * b / (b + BM25_SATURATION), stem)
                                 for (stem, *_), v, b in zip(chunks, vectors, bm, strict=True)), reverse=True)
                cache[q] = list(dict.fromkeys(stem for _, stem in scored))
            return cache[q]

        rows: dict[str, list] = defaultdict(list)

        def add(form: str, ranked: list[str], relevant: set[str], rows=rows) -> None:
            rows[form].append((len(set(ranked[:k]) & relevant) / k,
                               next((1 / (i + 1) for i, d in enumerate(ranked) if d in relevant), 0.0)))

        for q, rel in ANALYST_QUERIES:
            if rel is not None:
                add("specific questions", search(q), rel)
        for q, rel in PARAPHRASED_QUERIES:
            add("paraphrased questions", search(q), rel)
        for case in cases:
            relevant = TECHNIQUE_DOCS.get(case["truth"])
            for q, rel in ANALYST_QUERIES:
                if rel is None and relevant:
                    add("incident questions, question only", search(q), relevant)
                    add("incident questions, with incident context", search(q + " " + case["expansion"]), relevant)
                    assert needs_context_expansion(q)
        out[model] = {form: {"precision_at_3": round(statistics.mean(p for p, _ in r), 4),
                             "mrr": round(statistics.mean(m for _, m in r), 4), "n_queries": len(r)} for form, r in rows.items()}
    return {"models": out, "note":
            "Weighted sum of embedding similarity and saturated BM25 as in the application (embedding weight 0.3 for hashing, "
            "0.7 for the semantic model). Most questions have one relevant document, so precision@3 is at most 0.333 for them. "
            "Incident questions are judged against the documents on the true explanation's techniques."}


def to_markdown(r: dict) -> str:
    f = lambda v: "—" if v is None else (f"{v:.3f}" if isinstance(v, float) else str(v))  # noqa: E731
    lines = [f"# Evaluation results (generated {r['meta']['generated_at']})", "",
             f"Scenarios: {', '.join(r['meta']['scenarios'])} · evaluation seeds {r['meta']['seeds'][0]}–{r['meta']['seeds'][-1]} "
             f"({len(r['meta']['seeds'])} per scenario) · development, validation and learning seeds excluded · "
             f"runtime {r['meta']['runtime_seconds']} s", "", "> " + r["meta"]["note"], "",
             "## Evidence selection / correlation (malicious scenarios, mean over runs)", "",
             "| Method | Event precision | Event recall | Event F1 | Pair precision | Pair recall | FPR (benign events selected) | Mean events selected |",
             "|---|---|---|---|---|---|---|---|"]
    for m, v in r["selection"]["all_malicious"].items():
        lines.append(f"| {m} | {f(v['event_precision'])} | {f(v['event_recall'])} | {f(v['event_f1'])} | {f(v['pair_precision'])} | "
                     f"{f(v['pair_recall'])} | {f(v['false_positive_rate'])} | {f(v['mean_selected'])} |")
    if "normal" in r["selection"]:
        lines += ["", "Normal-only scenario (no malicious events): FPR per method — " + ", ".join(
            f"{m} {f(v['false_positive_rate'])}" for m, v in r["selection"]["normal"].items())]
    lines += ["", "## Hypothesis ranking", "",
              "| Ranker | MRR (malicious) | Top-1 accuracy | Normal: top hypothesis benign |" + "".join(
                  f" Top-1 {s} |" for s in SCENARIOS if s != "normal"),
              "|---|---|---|---|" + "---|" * (len(SCENARIOS) - 1)]
    for name, v in r["ranking"].items():
        lines.append(f"| {name} | {f(v['mrr'])} | {f(v['top1_accuracy'])} | {f(v['normal_top_benign_rate'])} |" + "".join(
            f" {f(v['per_scenario_top1'].get(s))} |" for s in SCENARIOS if s != "normal"))
    ct = r["ranking"]["causaltrace"]
    lines += ["", f"CausalTrace top-hypothesis evidence coverage {f(ct.get('evidence_coverage'))}, support precision "
              f"{f(ct.get('support_precision'))}, false-incident rate on normal data {f(ct.get('normal_false_incident_rate'))}.",
              "", "## Confidence calibration", ""]
    for kind, c in r["calibration"].items():
        lines += [f"### {kind[0].upper()}{kind[1:]}", "",
                  f"Brier score {f(c['brier'])}, ECE {f(c['ece'])} over {c['n']} hypothesis instances. {c['definition']}", "",
                  "| Bin | n | Mean confidence | Accuracy |", "|---|---|---|---|"]
        lines += [f"| {b['bin']} | {b['n']} | {f(b['mean_confidence'])} | {f(b['accuracy'])} |" for b in c["bins"]] + [""]
    cfr = r["counterfactual"]
    if cfr:
        lines += ["", "## Counterfactual sensitivity", "",
                  f"Removing the 5 most influential supporting records changed top-hypothesis confidence by "
                  f"{f(cfr['mean_delta_removing_influential'])} on average, versus {f(cfr['mean_delta_removing_unrelated'])} "
                  f"for 5 unrelated records; influential removal had the larger negative effect in "
                  f"{f(cfr['influential_more_impactful_rate'])} of {cfr['n']} runs. Share of influential records that are "
                  f"truly malicious (malicious scenarios): {f(cfr['influential_evidence_precision'])}."]
    rt = r["retrieval"]
    lines += ["", "## Retrieval relevance", "", "| Embedding | Questions | Precision@3 | MRR | Queries |", "|---|---|---|---|---|"]
    lines += [f"| {model} | {form} | {f(v['precision_at_3'])} | {f(v['mrr'])} | {v['n_queries']} |"
              for model, forms in rt["models"].items() for form, v in forms.items()]
    lines += ["", rt["note"], "", "## Latency", "",
              f"End-to-end evidence expansion + reconstruction per investigation: mean {r['latency_ms']['mean']} ms, "
              f"median {r['latency_ms']['median']} ms, p95 {r['latency_ms']['p95']} ms (n={r['latency_ms']['n']}, single "
              "process, includes bootstrap uncertainty)."]
    return "\n".join(lines) + "\n"


def save(results: dict, out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    j = out_dir / "evaluation_results.json"
    m = out_dir / "evaluation_results.md"
    j.write_text(json.dumps(results, indent=1, default=lambda o: None if isinstance(o, float) and math.isnan(o) else str(o)),
                 encoding="utf-8")
    m.write_text(to_markdown(results), encoding="utf-8")
    return j, m


__all__ = ["evaluate", "save", "replace"]
