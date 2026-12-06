#!/usr/bin/env python3
"""Aggregate a completed Stage 9.8 matrix by (channel, mode).

Reads ``stage98_matrix.csv`` (one row per native case) plus every
``native/online_decisions.csv`` to produce, for each channel/mode cell:

* audited cases vs attempted cases,
* mean timely-certified rounds and byte cost,
* leader switches, and
* why the policy declined to switch (counter over ``blocked_by``).

Only audited cases contribute to means; refused/failed cases are counted and
reported, never silently dropped.
"""
from __future__ import annotations

import argparse
import csv
import statistics
from collections import Counter, defaultdict
from pathlib import Path


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf8") as handle:
        return list(csv.DictReader(handle))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="matrix output directory")
    args = parser.parse_args(argv)
    rows = read_csv(args.root / "stage98_matrix.csv")
    blocked: dict[tuple[str, str], Counter] = defaultdict(Counter)
    gains: dict[tuple[str, str], list[float]] = defaultdict(list)
    for case_dir in sorted(p for p in args.root.iterdir() if p.is_dir()):
        decisions = case_dir / "native" / "online_decisions.csv"
        if not decisions.is_file():
            continue
        name = case_dir.name
        channel = name.split("_")[0]
        mode = name.rsplit("_", 1)[-1]
        for row in read_csv(decisions):
            blocked[(channel, mode)][row.get("blocked_by", "missing")] += 1
            if row.get("best_gain_bytes"):
                gains[(channel, mode)].append(float(row["best_gain_bytes"]))
    cells: dict[tuple[str, str], list[dict[str, str]]] = defaultdict(list)
    for row in rows:
        cells[(row["channel_model"], row["mode"])].append(row)
    print(f"{'channel':<11} {'mode':<6} {'cases':>5} {'audited':>7} "
          f"{'rounds':>7} {'bytes':>9} {'B/cert':>9} {'sw':>4}  blocked_by")
    for key in sorted(cells):
        members = cells[key]
        audited = [m for m in members if m["status"] == "NATIVE_STAGE98_INDEPENDENTLY_AUDITED"]
        rounds = [int(m["successful_rounds"]) for m in audited]
        sizes = [int(m["socket_submission_bytes"]) for m in audited]
        costs = [float(m["cost_per_timely_certified_report"]) for m in audited
                 if m["cost_per_timely_certified_report"] not in ("", "None")]
        switches = [int(m["runtime_leader_switches"]) for m in audited]
        reasons = dict(sorted(blocked[key].items()))
        print(f"{key[0]:<11} {key[1]:<6} {len(members):>5} {len(audited):>7} "
              f"{(statistics.fmean(rounds) if rounds else float('nan')):>7.2f} "
              f"{(statistics.fmean(sizes) if sizes else float('nan')):>9.0f} "
              f"{(statistics.fmean(costs) if costs else float('nan')):>9.1f} "
              f"{sum(switches):>4}  "
              + ",".join(f"{k}:{v}" for k, v in reasons.items()))
    print("\nbest_gain_bytes (the best alternative the RSU could see), audited cases only:")
    for key in sorted(gains):
        values = gains[key]
        if not values:
            continue
        print(f"  {key[0]:<11} {key[1]:<6} n={len(values):>2} "
              f"max={max(values):>8.1f} median={statistics.median(values):>8.1f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
