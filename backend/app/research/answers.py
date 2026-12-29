"""How good are the assistant's answers? Rule engine against the configured AI model.

    python -m app.research.answers --provider builtin --out builtin.json
    python -m app.research.answers --provider ollama --out ollama.json       (a small model on a CPU: about a minute per answer)

Investigations are built from generated incidents, so the true account, addresses and hosts are known. Every
question has checkable facts that a correct answer must contain. Reported per provider:

* completeness   share of the expected facts that the answer states
* correct        share of answers that state all of them
* invented       details (addresses, accounts, hosts, CVE and technique ids) found nowhere in the supplied evidence,
                 before and after the answer check (``app.rag.claims``)
* overclaiming   sentences that present a hypothesis as confirmed
* unanswerable   for questions the evidence cannot answer: the share in which the answer says so

It runs on a temporary database. The check is automatic; it does not judge style or reasoning.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCENARIOS = ("suspicious_auth", "multi_stage", "stolen_credentials", "ransomware")
SEED = 501
NEGATION = re.compile(r"\b(no|not|cannot|can't|unknown|unclear|insufficient|missing|unable|n't)\b", re.I)
TOPIC = re.compile(r"malware|family|wrote|author|creator|question|evidence does not show|material", re.I)


@dataclass
class Item:
    question: str
    expected: list[str]        # each entry: alternatives separated by "|"; empty = the evidence cannot answer it


def items(scenario: str, attack: list[dict[str, Any]]) -> list[Item]:
    """Questions whose answers follow from the incident's own records."""
    logons = [r for r in attack if r["event_type"] == "login_success"]
    accounts = sorted({r["user"] for r in logons if r.get("user")})
    source = logons[0]["src_ip"]
    out = [Item("Which address did the attacker log on from?", [source]),
           Item("What malware family was used, and who wrote it?", [])]
    if len(accounts) == 1:
        out.append(Item("Whose account was misused?", accounts))
    else:
        out.append(Item("Whose accounts were misused?", accounts[:3]))
    if scenario in ("suspicious_auth", "multi_stage"):
        out.append(Item("How did the intruder get in?", ["brute|guess|spray|failed log", source]))
    if scenario == "multi_stage":
        target = next(r["dst_ip"] for r in reversed(attack) if r.get("dst_ip") and r["event_type"] == "network_connection")
        out.append(Item("Was anything smuggled out, and where to?", [target]))
        out.append(Item("Which file server was used to collect documents?",
                        [next(r["device"] for r in attack if r["event_type"] == "file_access")]))
    if scenario == "ransomware":
        out.append(Item("Which machine's files were scrambled?", [next(r["device"] for r in attack if r["event_type"] == "file_modify")]))
        out.append(Item("Which ATT&CK technique describes this?", ["T1486|T1490"]))
    if scenario == "stolen_credentials":
        out.append(Item("Which ATT&CK technique describes this?", ["T1550|T1078|T1021"]))
    return out


def build_case(db: Any, scenario: str, seed: int, model: Any) -> tuple[Any, list[dict[str, Any]]]:
    from sqlalchemy import select

    from app.models import Anomaly, Dataset, Investigation, SecurityEvent
    from app.research.synthetic import generate
    from app.services import anomaly_service, investigation_service
    from app.services.ingestion_service import ingest_records

    g = generate(scenario, seed=seed)
    ds = Dataset(name=scenario, source_type="synthetic", scenario=scenario, seed=seed, status="processing")
    db.add(ds)
    db.flush()
    ingest_records(db, ds, g.records)
    anomaly_service.detect(db, ds.id, model)
    top = db.scalars(select(SecurityEvent.id).join(Anomaly, Anomaly.event_id == SecurityEvent.id)
                     .where(SecurityEvent.dataset_id == ds.id).order_by(Anomaly.score.desc()).limit(10)).all()
    inv = Investigation(title="Case under review", description="", priority="high")  # the title must not give it away
    db.add(inv)
    db.commit()
    investigation_service.add_events(db, inv, list(top), user_id=None, reason="evaluation")
    related = investigation_service.suggest_related(db, inv, limit=200)
    investigation_service.add_events(db, inv, [r["event"]["id"] for r in related], user_id=None, reason="expansion")
    investigation_service.reconstruct_investigation(db, inv)
    return inv, [r for r in g.records if r.get("gt_malicious")]


def _pattern(value: str) -> str:
    """The value as a whole word; "Anna Keller" also counts as anna.keller."""
    return rf"(?<![\w.]){re.escape(value.lower())}".replace(r"\.", "[. ]")


def score(item: Item, answer: str) -> float:
    text = answer.lower()
    if not item.expected:
        # one sentence must say that the thing asked about is not known; a general disclaimer does not count
        return float(any(NEGATION.search(s) and TOPIC.search(s) for s in re.split(r"(?<=[.!?])\s+|\n", answer)))
    return sum(any(re.search(_pattern(a), text) for a in e.split("|")) for e in item.expected) / len(item.expected)


def run(scenarios: list[str], seed: int, log: Any = print) -> dict[str, Any]:
    from app.core.database import Base, SessionLocal, engine
    from app.main import ensure_roles
    from app.ml.anomaly_detector import DetectorConfig
    from app.models import Dataset
    from app.rag import claims, llm
    from app.research.synthetic import generate
    from app.services import anomaly_service, rag_service
    from app.services.ingestion_service import ingest_records
    from app.services.knowledge_service import seed_knowledge_base

    raw: list[str] = []
    original = llm.generate

    def recording(system: str, user: str) -> Any:
        result = original(system, user)
        raw.append(result.text)
        return result

    llm.generate = recording
    Base.metadata.create_all(engine)
    rows = []
    with SessionLocal() as db:
        ensure_roles(db)
        seed_knowledge_base(db)
        base = Dataset(name="baseline", source_type="synthetic", scenario="normal", seed=1000, status="processing")
        db.add(base)
        db.flush()
        ingest_records(db, base, generate("normal", seed=1000).records)
        model = anomaly_service.train(db, [base.id], DetectorConfig(), user_id=None)
        for scenario in scenarios:
            inv, attack = build_case(db, scenario, seed, model)
            for item in items(scenario, attack):
                raw.clear()
                started = time.perf_counter()
                r = rag_service.answer(db, item.question, investigation=inv)
                check = r["grounding"].get("claims") or {}
                rows.append({
                    "scenario": scenario, "question": item.question, "expected": item.expected, "mode": r["mode"],
                    "score": round(score(item, r["answer"]), 3), "score_unchecked": round(score(item, raw[0]), 3) if raw else None,
                    "facts": len(claims.facts(raw[0] if raw else r["answer"])), "invented": len(check.get("unsupported", [])),
                    "miscited": len(check.get("miscited", [])), "overclaims": len(check.get("overclaims", [])),
                    "citations": len(r["grounding"]["citations_used"]), "seconds": round(time.perf_counter() - started, 1),
                    "answer": r["answer"], "raw_answer": raw[0] if raw else None, "warnings": r["warnings"]})
                log(f"{scenario:18s} {rows[-1]['score']:.2f} {rows[-1]['seconds']:6.1f} s  {item.question}")
    return {"seed": seed, "summary": summarize(rows), "rows": rows}


def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    answerable = [r for r in rows if r["expected"]]
    other = [r for r in rows if not r["expected"]]
    mean = lambda xs: round(sum(xs) / len(xs), 3) if xs else None  # noqa: E731
    return {"answers": len(rows), "completeness": mean([r["score"] for r in answerable]),
            "correct": mean([float(r["score"] == 1) for r in answerable]),
            "correct_before_check": mean([float(r["score_unchecked"] == 1) for r in answerable if r["score_unchecked"] is not None]),
            "unanswerable_admitted": mean([r["score"] for r in other]),
            "answers_with_invented_details_before_check": mean([float(r["invented"] > 0) for r in rows]),
            "answers_with_wrong_citation_flagged": mean([float(r["miscited"] > 0) for r in rows]),
            "answers_overclaiming_flagged": mean([float(r["overclaims"] > 0) for r in rows]),
            "median_seconds": sorted(r["seconds"] for r in rows)[len(rows) // 2]}


def main() -> None:
    p = argparse.ArgumentParser(prog="python -m app.research.answers", description=__doc__.split("\n")[0])
    p.add_argument("--provider", default="builtin", choices=["builtin", "ollama", "anthropic", "openai"])
    p.add_argument("--scenarios", default=",".join(SCENARIOS))
    p.add_argument("--seed", type=int, default=SEED)
    p.add_argument("--out", type=Path)
    a = p.parse_args()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        folder = Path(tmp).as_posix()
        # set before the first import of the settings, so that no real data is touched
        os.environ.update(DATABASE_URL=f"sqlite:///{folder}/eval.db", DATA_DIR=folder, MODEL_DIR=f"{folder}/models",
                          LLM_PROVIDER=a.provider, JOB_EMBEDDED_WORKER="false")
        result = {"provider": a.provider, **run(a.scenarios.split(","), a.seed)}
        from app.core.database import engine
        engine.dispose()
    if a.out:
        a.out.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(result["summary"], indent=1))


if __name__ == "__main__":
    main()
