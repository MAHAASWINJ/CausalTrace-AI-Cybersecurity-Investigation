"""Run the research evaluation and write docs/research/results/.

Usage (from backend/):  python -m scripts.run_evaluation [--seeds 101-110] [--quick]
"""
from __future__ import annotations

import argparse

from app.core.config import PROJECT_ROOT
from app.research.evaluation import evaluate, save


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--seeds", default="101-110", help="inclusive range, e.g. 101-110")
    p.add_argument("--quick", action="store_true", help="2 seeds, for smoke testing")
    a = p.parse_args()
    lo, hi = (int(x) for x in a.seeds.split("-"))
    seeds = [101, 102] if a.quick else list(range(lo, hi + 1))
    print(f"Evaluating seeds {seeds}")
    res = evaluate(seeds)
    j, m = save(res, PROJECT_ROOT / "docs" / "research" / "results")
    print(f"wrote {j}\nwrote {m}")
    print(m.read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
