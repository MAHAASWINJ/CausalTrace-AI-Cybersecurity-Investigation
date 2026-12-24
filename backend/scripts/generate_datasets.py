"""Write reproducible synthetic datasets (CSV + JSON) with ground truth to datasets/.

Usage (from backend/):  python -m scripts.generate_datasets [--out ../datasets/samples]
"""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

from app.core.config import PROJECT_ROOT
from app.research.synthetic import SCENARIOS, generate

FIELDS = ["event_id", "timestamp", "event_type", "source", "source_host", "user", "src_ip", "dst_ip", "dst_port", "device",
          "process", "parent_process", "file_path", "resource", "action", "outcome", "session_id", "bytes_out", "message",
          "gt_malicious", "gt_incident", "gt_stage"]

SEEDS = {"normal": 1000, "suspicious_auth": 11, "multi_stage": 12, "incomplete": 13, "contradictory": 14, "combined": 42}


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--out", default=str(PROJECT_ROOT / "datasets" / "samples"))
    out = Path(p.parse_args().out)
    out.mkdir(parents=True, exist_ok=True)
    manifest = {}
    for sc in SCENARIOS:
        g = generate(sc, seed=SEEDS[sc])
        (out / f"{sc}_seed{g.seed}.json").write_text(json.dumps(g.records, indent=0, ensure_ascii=False), encoding="utf-8")
        with open(out / f"{sc}_seed{g.seed}.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=FIELDS, extrasaction="ignore")
            w.writeheader()
            w.writerows(g.records)
        manifest[sc] = {"seed": g.seed, "records": len(g.records), "truth": g.truth}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"wrote {len(SCENARIOS)} scenarios to {out}")


if __name__ == "__main__":
    main()
