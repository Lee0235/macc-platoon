#!/usr/bin/env python3
"""Two-panel figure for the Stage 9.8 45-cell matrix.

Panel A: socket submission bytes per channel x mode (mean over 5 RNG runs).
Panel B: how many audited rounds had 18 / 19 / 20 timely-verified states,
which is the only place where the three channels differ.

English labels on purpose: the figure is meant for the manuscript, and the
plot must not depend on a CJK font being installed on the build machine.
"""
from __future__ import annotations

import argparse
import csv
import json
import statistics
from collections import Counter, defaultdict
from pathlib import Path

MODES = ("fixed", "score", "cost")
CHANNELS = ("baseline", "nakagami", "correlated")
COLORS = {"fixed": "#4c78a8", "score": "#f58518", "cost": "#54a24b"}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--out", type=Path, default=Path("figures/stage98_matrix45.png"))
    args = parser.parse_args(argv)
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    rows = list(csv.DictReader((args.root / "stage98_matrix.csv").open(encoding="utf8")))
    sizes: dict[tuple[str, str], list[int]] = defaultdict(list)
    for row in rows:
        sizes[(row["channel_model"], row["mode"])].append(int(row["socket_submission_bytes"]))
    coverage: dict[str, Counter] = defaultdict(Counter)
    for path in args.root.glob("*/native/stage98_strict_summary.json"):
        summary = json.loads(path.read_text())
        channel = path.parent.parent.name.split("_")[0]
        for detail in summary["round_details"]:
            coverage[channel][detail["verified_timely_states"]] += 1

    figure, (left, right) = plt.subplots(1, 2, figsize=(11.5, 4.2), gridspec_kw={"width_ratios": [1.35, 1]})
    width = 0.26
    for index, mode in enumerate(MODES):
        means, errors, positions = [], [], []
        for channel_index, channel in enumerate(CHANNELS):
            values = sizes[(channel, mode)]
            means.append(statistics.fmean(values))
            errors.append(statistics.stdev(values) if len(values) > 1 else 0.0)
            positions.append(channel_index + (index - 1) * width)
        left.bar(positions, means, width, yerr=errors, capsize=3,
                 label=mode, color=COLORS[mode], edgecolor="black", linewidth=0.4)
    left.set_xticks(range(len(CHANNELS)))
    left.set_xticklabels(CHANNELS)
    left.set_ylim(66000, 74000)
    left.set_ylabel("socket submission bytes per run")
    left.set_title("(a) Bytes per run, mean of 5 RNG runs (all 4/4 timely)")
    left.legend(frameon=False, ncol=3, fontsize=9)
    left.grid(axis="y", alpha=0.25)

    states = (18, 19, 20)
    hatch = {18: "//", 19: "..", 20: ""}
    for index, channel in enumerate(CHANNELS):
        bottom = 0
        for value in states:
            count = coverage[channel][value]
            if not count:
                continue
            right.bar(index, count, bottom=bottom, color="#9ecae1" if value < 20 else "#deebf7",
                      edgecolor="black", linewidth=0.4, hatch=hatch[value])
            if count >= 4:
                right.text(index, bottom + count / 2, str(value), ha="center", va="center", fontsize=9)
            bottom += count
    right.set_xticks(range(len(CHANNELS)))
    right.set_xticklabels(CHANNELS)
    right.set_ylabel("audited rounds (out of 60)")
    right.set_title("(b) Timely verified states per round: only nakagami loses any")
    right.grid(axis="y", alpha=0.25)

    figure.tight_layout()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    figure.savefig(args.out, dpi=200)
    print("wrote", args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
