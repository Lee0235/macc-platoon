#!/usr/bin/env python3
"""Stage 9.8 decision observability analyser.

Reads the ``online_decisions.csv`` files written by the native runs and answers
three questions that the plain summary cannot answer:

1. How often did a strictly better candidate actually exist?
2. When one existed, which gate refused the switch (residency, or the
   cost break-even)?
3. What would the byte break-even have done at other thresholds?

The third answer is a *counterfactual computed from the observations logged
under the executed policy*. It is NOT a native result: a different threshold
changes the leader, which changes later observations. It is reported only to
choose a small number of native confirmation points, never as a performance
claim by itself.
"""
from __future__ import annotations

import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

COST_MULTIPLIER = 24000.0
NON_COST_MULTIPLIER = 12000.0


def load(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf8") as handle:
        return list(csv.DictReader(handle))


def analyse_run(path: Path) -> dict:
    rows = load(path)
    record_path = path.parent / "stage98_run_record.json"
    record = json.loads(record_path.read_text()) if record_path.is_file() else {}
    mode = record.get("config", {}).get("mode", path.parent.parent.name.rsplit("_", 1)[-1])
    multiplier = COST_MULTIPLIER if mode == "cost" else NON_COST_MULTIPLIER
    reasons = Counter(row.get("blocked_by", "missing_column") for row in rows)
    gains = [float(row["best_gain_bytes"]) for row in rows if row.get("best_gain_bytes")]
    gates = [float(row["gate_bytes"]) for row in rows if row.get("gate_bytes")]
    return dict(
        case=path.parent.parent.name,
        mode=mode,
        channel_model=record.get("config", {}).get("channel_model"),
        rng_run=record.get("rng_run"),
        decisions=len(rows),
        switches=sum(int(row["switched"]) for row in rows),
        blocked_by=dict(sorted(reasons.items())),
        best_gain_bytes_max=max(gains) if gains else None,
        best_gain_bytes_values=gains,
        gate_bytes=gates[0] if gates else (1500.0 + 300.0),
        implied_threshold=(gates[0] / multiplier) if gates else None,
        counterfactual_switches=counterfactual(rows, multiplier),
    )


def counterfactual(rows: list[dict[str, str]], multiplier: float,
                   grid=(0.010, 0.015, 0.019, 0.025, 0.031, 0.0375, 0.05, 0.075)) -> dict:
    """Count decisions a cheaper break-even would have triggered, all else equal."""
    out = {}
    for threshold in grid:
        bytes_gate = threshold * multiplier
        count = 0
        for row in rows:
            gain = float(row.get("best_gain_bytes") or 0.0)
            residency = row.get("blocked_by") not in ("residency",)
            if gain > bytes_gate and residency:
                count += 1
        out[f"{threshold:.4f}"] = count
    return out


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("roots", nargs="+", type=Path,
                        help="directories to search for native/online_decisions.csv")
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(argv)
    files: list[Path] = []
    for root in args.roots:
        files.extend(sorted(root.rglob("native/online_decisions.csv")))
    if not files:
        print("no online_decisions.csv found")
        return 1
    results = [analyse_run(path) for path in files]
    width = max(len(r["case"]) for r in results)
    print(f"{'case'.ljust(width)}  mode        dec  sw  max_gain_B  gate_B  blocked_by")
    for item in results:
        max_gain = "n/a" if item["best_gain_bytes_max"] is None else f"{item['best_gain_bytes_max']:.1f}"
        reasons = ",".join(f"{k}:{v}" for k, v in item["blocked_by"].items())
        print(f"{item['case'].ljust(width)}  {str(item['mode']):<10}  {item['decisions']:>3}  "
              f"{item['switches']:>2}  {max_gain:>10}  {item['gate_bytes']:>6.0f}  {reasons}")
    print("\ncounterfactual switch count by break-even threshold (observational, not native):")
    thresholds = sorted({k for item in results for k in item["counterfactual_switches"]})
    print("case".ljust(width) + "  " + "  ".join(t.rjust(6) for t in thresholds))
    for item in results:
        cells = "  ".join(str(item["counterfactual_switches"][t]).rjust(6) for t in thresholds)
        print(item["case"].ljust(width) + "  " + cells)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(results, indent=2) + "\n", encoding="utf8")
        print("\nwrote " + str(args.json_out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
