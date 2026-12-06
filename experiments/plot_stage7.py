#!/usr/bin/env python3
"""Plot Stage 7 exported means with English graph annotations."""
import argparse
import csv
from pathlib import Path


def plot(infile: Path, out_dir: Path, scenario: str = "loss"):
    import matplotlib.pyplot as plt
    rows = list(csv.DictReader(infile.open(newline="", encoding="utf-8")))
    rows = [r for r in rows if r["scenario"] == scenario
            and r["strategy"] in ("fixed", "adaptive")]
    mode_labels = {"broadcast_zlib": "Broadcast",
                   "broadcast_zlib_nack": "NACK repair",
                   "broadcast_zlib_fallback": "NACK + fallback",
                   "unicast_zlib": "Unicast",
                   "raw": "Raw"}
    modes = [x for x in mode_labels if any(r["mode"] == x for r in rows)]
    out_dir.mkdir(parents=True, exist_ok=True)
    outputs = []
    for metric, ylabel, title, filename in (
        ("mean_report_delivered_rounds", "Delivered reports (rounds)",
         f"{scenario.capitalize()} - delivery reliability", "stage7_delivery.svg"),
        ("mean_tx_bytes", "Application transmission bytes",
         f"{scenario.capitalize()} - network cost", "stage7_bytes.svg"),
    ):
        fig, ax = plt.subplots(figsize=(9, 4.5))
        xs = list(range(len(modes)))
        width = 0.35
        for offset, strategy in ((-0.5, "fixed"), (0.5, "adaptive")):
            values = [next(float(r[metric]) for r in rows
                           if r["mode"] == mode and r["strategy"] == strategy)
                      for mode in modes]
            ax.bar([i + offset * width for i in xs], values, width,
                   label=strategy.capitalize())
        ax.set_xticks(xs, [mode_labels[m] for m in modes])
        ax.set_ylabel(ylabel)
        ax.set_title(title)
        ax.legend()
        fig.tight_layout()
        outpath = out_dir/filename
        fig.savefig(outpath)
        plt.close(fig)
        outputs.append(str(outpath))
    return outputs


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--scenario", default="loss")
    args = parser.parse_args()
    print("\n".join(plot(args.input, args.out_dir, args.scenario)))


if __name__ == "__main__":
    main()
