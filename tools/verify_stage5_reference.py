"""Compare a Stage 5 nominal sweep against the publisher's reference CSV.

The v0.4.1 release ships ``examples/reference_nominal_summary_v041.csv`` produced by
its author (20 vehicles, 4 rounds, seeds 1-5). Re-running the same configuration
here must reproduce those numbers; otherwise the "add-only" merge is not
trustworthy. Only cells that are non-empty in the reference are compared, since
the reference was emitted with a slightly older column set.

Usage:
    python tools/verify_stage5_reference.py [--actual PATH] [--reference PATH]
Exit code 0 = match, 1 = mismatch or missing files.
"""
from __future__ import annotations
import argparse
import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KEY = ("scenario", "strategy", "seed")
# Latencies are float-formatted with limited precision; allow last-digit slack.
TOL = 1e-4


def load(path: Path) -> dict[tuple[str, ...], dict[str, str]]:
    with path.open("r", encoding="utf-8", newline="") as handle:
        return {tuple(row[k] for k in KEY): row for row in csv.DictReader(handle)}


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify Stage 5 nominal reference")
    ap.add_argument("--actual", type=Path,
                    default=ROOT / "results/stage5/nominal/nominal_summary.csv")
    ap.add_argument("--reference", type=Path,
                    default=ROOT / "examples/reference_nominal_summary_v041.csv")
    args = ap.parse_args()
    for path in (args.actual, args.reference):
        if not path.is_file():
            print(f"MISSING {path}", file=sys.stderr)
            return 1

    actual, reference = load(args.actual), load(args.reference)
    missing_keys = sorted(set(reference) - set(actual))
    if missing_keys:
        print(f"FAIL: {len(missing_keys)} reference rows absent from the run")
        for key in missing_keys[:5]:
            print("  missing", key)
        return 1

    mismatches, compared = [], 0
    for key, ref_row in reference.items():
        act_row = actual[key]
        for column, ref_value in ref_row.items():
            if column in KEY or ref_value.strip() == "":
                continue
            got = act_row.get(column, "")
            if got.strip() == "":
                mismatches.append((key, column, ref_value, "<empty>"))
                continue
            try:
                ref_num, got_num = float(ref_value), float(got)
            except ValueError:
                if ref_value.strip() != got.strip():
                    mismatches.append((key, column, ref_value, got))
                compared += 1
                continue
            compared += 1
            if abs(ref_num - got_num) > TOL * max(1.0, abs(ref_num)):
                mismatches.append((key, column, ref_value, got))

    print(f"rows compared   : {len(reference)}")
    print(f"cells compared  : {compared}")
    if mismatches:
        print(f"FAIL: {len(mismatches)} cell mismatches")
        for key, column, ref_value, got in mismatches[:15]:
            print(f"  {key} {column}: reference={ref_value} actual={got}")
        return 1
    print("PASS: Stage 5 nominal metrics reproduce the shipped reference CSV")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
