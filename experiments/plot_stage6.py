#!/usr/bin/env python3
"""Make reproducible, publication-oriented Stage6 PDF/SVG figures (English labels)."""
from __future__ import annotations

import argparse
import csv
from collections import defaultdict
from pathlib import Path
from statistics import mean


def main(argv=None):
    ap=argparse.ArgumentParser(description="Plot Stage6 simulated byte costs")
    ap.add_argument("--summary",type=Path,default=Path("results/stage6/nominal/stage6_summary.csv"))
    ap.add_argument("--out-dir",type=Path,default=Path("results/stage6/nominal/figures"))
    ap.add_argument("--format",choices=("svg","pdf","png"),default="svg")
    args=ap.parse_args(argv)
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    args.out_dir.mkdir(parents=True,exist_ok=True)
    with args.summary.open(newline="",encoding="utf-8") as fh:
        rows=list(csv.DictReader(fh))
    # Restrict to one sweep setting; no pooling across incomparable parameters.
    settings={(row["scenario"],row["sweep_axis"],row["sweep_value"],
               row["fault_budget"]) for row in rows}
    if len(settings)!=1:
        raise ValueError("select a single sweep setting, do not pool settings")
    buckets=defaultdict(list)
    for row in rows:
        buckets[row["condition"]].append(int(row["tx_bytes"]))
    labels=[x for x in (
        "direct__raw","aggregation__raw",
        "fixed__raw","fixed__unicast_zlib","fixed__unicast_zlib_self",
        "fixed__broadcast_raw","fixed__broadcast_zlib",
        "adaptive__raw","adaptive__unicast_zlib","adaptive__unicast_zlib_self",
        "adaptive__broadcast_raw","adaptive__broadcast_zlib") if x in buckets]
    vals=[mean(buckets[k])/1000 for k in labels]
    figure,ax=plt.subplots(figsize=(11,5.8))
    ax.bar(range(len(labels)), vals)
    ax.set_ylabel("Total application-layer transmitted bytes (kB)")
    ax.set_title("Stage 6: Signed evidence transport comparison (matched seeds)")
    ax.set_xticks(range(len(labels)), [x.replace("__"," / ") for x in labels],
                  rotation=50,ha="right",fontsize=8)
    ax.grid(axis="y",alpha=.2)
    figure.tight_layout()
    output=args.out_dir/f"stage6_total_bytes.{args.format}"
    figure.savefig(output)
    plt.close(figure)
    print(output)
    return 0


if __name__=="__main__":
    raise SystemExit(main())
