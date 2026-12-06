#!/usr/bin/env python3
"""Redraw Figs. 3, 6 and 8 in the style of Figs. 4, 5 and 7.

Each panel is written as its own vector PDF, with no in-figure title: the
panel labels and the work-point names belong to the LaTeX caption.  Style is
the one used by ``tmc_fig7_export.py``: serif, 8 pt labels, 7 pt ticks,
1.25 pt lines, 3.3 pt markers, dotted grid at 0.18 alpha.

Inputs are the archived results, read-only:
    results/stage981/calibration/classification.json   (Fig. 3)
    paper/fig4_data.csv                                (Fig. 6)
    results/stage982/replay_summary_B.json             (Fig. 8)

Usage, from the repository root:
    python experiments/tmc_unified_figs.py [--out paper/figures]
"""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.colors import LinearSegmentedColormap
from matplotlib.cm import ScalarMappable
from matplotlib.colors import Normalize

ROOT = Path(__file__).resolve().parent.parent
PAPER = ROOT / "paper"

COLOURS = ["tab:blue", "tab:orange", "tab:green"]
MARKERS = ["o", "s", "^"]
LINES = ["-", "--", "-."]


def use_style() -> None:
    plt.rcParams.update({
        "font.family": "serif", "font.size": 8, "axes.labelsize": 8,
        "xtick.labelsize": 7, "ytick.labelsize": 7, "legend.fontsize": 6,
        "axes.linewidth": 0.8, "xtick.major.width": 0.8,
        "ytick.major.width": 0.8, "pdf.fonttype": 42, "ps.fonttype": 42,
    })


def save(fig, out: Path, name: str) -> None:
    fig.tight_layout()
    for ext in ("pdf", "png"):
        fig.savefig(out / f"{name}.{ext}", dpi=300, bbox_inches="tight")
    plt.close(fig)


# --------------------------------------------------------------------- Fig. 3
def fig3(out: Path) -> None:
    cal = json.load(open(ROOT / "results" / "stage981" / "calibration"
                         / "classification.json", encoding="utf8"))
    pooled = sorted(cal["pooled"], key=lambda p: p["level"])
    labels = [f"{p['level']:.1f}" for p in pooled]
    rate = [p["timely_rate"] for p in pooled]
    x = list(range(len(pooled)))
    frozen = [i for i, p in enumerate(pooled)
              if abs(p["level"] - 2.6) < 1e-9 or abs(p["level"] - 2.7) < 1e-9
              or abs(p["level"] - 2.8) < 1e-9]

    fig, ax = plt.subplots(figsize=(3.3, 2.5))
    ax.plot(x, rate, color=COLOURS[0], linewidth=1.25, marker="o",
            markersize=3.3, markerfacecolor="white", markeredgewidth=0.9,
            zorder=2)
    ax.plot([x[i] for i in frozen], [rate[i] for i in frozen], linestyle="none",
            marker="o", markersize=4.6, color=COLOURS[0], zorder=3)
    ax.set_xlabel("Path-loss exponent")
    ax.set_ylabel("Timely certification rate")
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_xlim(-0.4, len(x) - 0.6)
    ax.set_ylim(-0.06, 1.08)
    ax.set_yticks([0, 0.25, 0.5, 0.75, 1.0])
    ax.set_yticklabels(["0", "0.25", "0.50", "0.75", "1.00"])
    ax.grid(alpha=.18, linestyle=":")
    save(fig, out, "fig3_a_calibration")

    per = [p["per_mean"] for p in pooled]
    cov = [p["coverage_mean"] for p in pooled]
    fig, ax = plt.subplots(figsize=(3.3, 2.5))
    ax.bar(x, per, width=0.55, color=COLOURS[0], alpha=0.28,
           edgecolor=COLOURS[0], linewidth=0.8, label="Packet-error rate")
    ax.set_xlabel("Path-loss exponent")
    ax.set_ylabel("Packet-error rate")
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_xlim(-0.6, len(x) - 0.4)
    ax.set_ylim(0, 0.85)
    ax.set_yticks([0, 0.2, 0.4, 0.6, 0.8])
    ax.grid(alpha=.18, linestyle=":")

    ax2 = ax.twinx()
    ax2.plot(x, cov, color=COLOURS[1], linewidth=1.25, marker=MARKERS[1],
             markersize=3.3, label="Reachable states")
    ax2.set_ylabel("Reachable states (mean)")
    ax2.set_ylim(0, 24)
    ax2.set_yticks([0, 5, 10, 15, 20])
    ax2.tick_params(axis="y", width=0.8)
    save(fig, out, "fig3_b_witness")


# --------------------------------------------------------------------- Fig. 6
def fig6(out: Path) -> None:
    rows = list(csv.DictReader(open(PAPER / "fig4_data.csv", newline="",
                                    encoding="utf8")))
    vehicles = [f"V{i:03d}" for i in range(1, 21)]
    windows = ["t0258", "t0338", "t0418", "t0498", "t0578"]
    cmap = LinearSegmentedColormap.from_list(
        "missing", ["#f7fbff", "#c6dbef", "#6baed6", "#2171b5", "#08306b"])
    cmap.set_bad("#c9cdd6")
    panels = [("W0", "fig6_a_saturated"), ("W1", "fig6_b_transitional"),
              ("W2", "fig6_c_wiped")]

    for wp, name in panels:
        sel = [r for r in rows if r["work_point"] == wp]
        sel.sort(key=lambda r: (windows.index(r["window"]), r["candidate"]))
        miss = np.array([[float(r[f"miss_{v}"]) for v in vehicles] for r in sel])
        local = np.array([[float(r[f"local_{v}"]) for v in vehicles] for r in sel])
        masked = np.ma.masked_array(miss, mask=(local >= 4))

        fig, (ax, cax) = plt.subplots(
            1, 2, figsize=(2.4, 2.45),
            gridspec_kw={"width_ratios": [1, 0.05], "wspace": 0.06})
        mesh = ax.pcolormesh(np.arange(21) - 0.5, np.arange(len(sel) + 1) - 0.5,
                             masked, cmap=cmap, vmin=-0.5, vmax=4.5,
                             edgecolors="white", linewidth=0.25)
        for b in range(1, 5):
            ax.axhline(b * 3 - 0.5, color="black", linewidth=0.7)
        ax.set_xlim(-0.5, 19.5)
        ax.set_ylim(len(sel) - 0.5, -0.5)
        ax.set_xticks(range(0, 20, 2))
        ax.set_xticklabels([str(i + 1) for i in range(0, 20, 2)])
        ax.set_yticks([1.0, 4.0, 7.0, 10.0, 13.0])
        ax.set_yticklabels(["1", "2", "3", "4", "5"])
        ax.set_xlabel("Vehicle index")
        ax.set_ylabel("Window")
        ax.tick_params(length=2, pad=1.5, width=0.8)
        for sp in ax.spines.values():
            sp.set_linewidth(0.6)

        cb = fig.colorbar(mesh, cax=cax, ticks=[0, 1, 2, 3, 4])
        cb.ax.tick_params(labelsize=6, length=2, width=0.6, pad=1.5)
        cb.ax.yaxis.set_ticks_position("right")
        cb.outline.set_linewidth(0.6)
        cb.set_label("Missing rounds", fontsize=6.5, labelpad=2)
        save(fig, out, name)


# --------------------------------------------------------------------- Fig. 8
def fig8(out: Path) -> None:
    data = json.load(open(ROOT / "results" / "stage982" / "replay_summary_B.json",
                          encoding="utf8"))
    names = {"W0": r"$W_{\mathrm{sat}}$", "W1": r"$W_{\mathrm{tra}}$",
             "W2": r"$W_{\mathrm{null}}$"}
    fig, ax = plt.subplots(figsize=(3.3, 2.5))
    for j, wp in enumerate(("W0", "W1", "W2")):
        xs, ys = [], []
        for arm in data["arms"]:
            if arm["work_point"] != wp:
                continue
            xs += [r["base_corrected"] for r in arm["rounds"]]
            ys += [r["base_legacy"] for r in arm["rounds"]]
        ax.scatter(xs, ys, s=14, marker=MARKERS[j], color=COLOURS[j],
                   edgecolors="white", linewidths=0.3, label=names[wp], zorder=3)
    lim = [0.44, 0.82]
    ax.plot(lim, lim, color=".45", linewidth=0.8, linestyle="--", zorder=1)
    ax.set_xlim(lim)
    ax.set_ylim(lim)
    ax.set_xlabel("Base score (role-aware)")
    ax.set_ylabel("Base score (reception-based)")
    ax.set_xticks([0.45, 0.55, 0.65, 0.75])
    ax.set_yticks([0.45, 0.55, 0.65, 0.75])
    ax.grid(alpha=.18, linestyle=":")
    ax.legend(loc="upper left", frameon=True, framealpha=.9, edgecolor=".8",
              handletextpad=.4, borderpad=.4)
    save(fig, out, "fig8_replay")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=PAPER / "figures")
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    use_style()
    fig3(args.out)
    fig6(args.out)
    fig8(args.out)
    print("written:", ", ".join(sorted(p.name for p in args.out.glob("fig[368]_*.pdf"))))


if __name__ == "__main__":
    main()
