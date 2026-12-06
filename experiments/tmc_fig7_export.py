#!/usr/bin/env python3
"""Draw the four panels of Fig. 7 from the frozen dense-sensitivity results.

Panels (a) and (b) read ``summary/curve_data.csv``; panels (c) and (d) read
``summary/round_metrics.csv``.  Both files are checked against the hashes the
run recorded in ``summary/summary.json`` before anything is drawn.

Style follows the archived channel panels: serif 8 pt, 3.3 x 2.5 in panels,
the same marker, line and colour assignment per arm.

Usage, from the repository root:
    python experiments/tmc_fig7_export.py [--out paper/figures]
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Rectangle

ROOT = Path(__file__).resolve().parent.parent
RESULT = ROOT / "results" / "tmc_gen_dense_pilot"
SUMMARY = RESULT / "summary"

ORDER = ("F", "T", "S", "O1800", "O200", "P")
LABEL = {"F": "Fixed", "T": "Fixed target", "S": "Scheduled",
         "O1800": "Cost (1800)", "O200": "Cost (200)", "P": "Probe"}
STYLE_INDEX = {"F": 0, "T": 1, "S": 2, "P": 3, "O1800": 5, "O200": 6}
MARKERS = ["o", "s", "^", "D", "v", "P", "X"]
LINES = ["-", "--", "-.", ":", "-", "--", "-."]
COLOURS = ["tab:blue", "tab:orange", "tab:green", "tab:red",
           "tab:purple", "tab:brown", "tab:pink"]

OUTLINE = "#2f6a52"
BASE = {"n": 20.0, "quorum_ratio": 0.65, "spacing": 1.0, "speed": 1.0,
        "exponent": 2.7, "layout": "center"}
AXES = tuple(BASE)


def axis_label(row):
    dev = [k for k in AXES
           if (row[k] != BASE[k] if k == "layout" else abs(float(row[k]) - BASE[k]) > 1e-9)]
    if not dev:
        return "base"
    return dev[0] if len(dev) == 1 else "joint"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load(path: Path):
    with open(path, newline="") as fh:
        return list(csv.DictReader(fh))


def checked():
    meta = json.load(open(SUMMARY / "summary.json"))
    for name in ("curve_data.csv", "round_metrics.csv"):
        got = sha256(SUMMARY / name)
        if meta["output_sha256"].get(name) != got:
            raise SystemExit(f"{name} differs from the audited hash; refusing to draw")
    if not (meta.get("reaudited") and meta.get("eligible_for_export")):
        raise SystemExit("run is not re-audited and export-eligible")
    return load(SUMMARY / "curve_data.csv"), load(SUMMARY / "round_metrics.csv")


def cells(rounds):
    """One entry per condition, listing the four rounds in order."""
    rows = defaultdict(lambda: defaultdict(dict))
    for r in rounds:
        for k in ("round", "state_quorum", "collected_states", "timely"):
            r[k] = float(r[k])
        r["round"] = int(r["round"])
        rows[r["condition_id"]][r["round"]][r["arm"]] = r
    out = []
    for cid, byround in rows.items():
        head = byround[0]["F"]
        fixed = [a for a in byround[0] if a in ("F", "T") or a.startswith("fixed_")]
        d, g = [], []
        for i in sorted(byround):
            qref = byround[i]["F"]["collected_states"]
            qbest = max(byround[i][a]["collected_states"] for a in fixed if a in byround[i])
            d.append(byround[i]["F"]["state_quorum"] - qref)
            g.append(qbest - qref)
        out.append(dict(q=head["state_quorum"], alpha=float(head["exponent"]),
                        axis=axis_label(head), spread=head["layout"] == "spread",
                        d=d, g=g))
    return out


def panel_a(ax, curve):
    for arm in ORDER:
        pts = [r for r in curve if r["axis"] == "quorum_ratio"
               and r["arm"] == arm and r["metric"] == "certification"]
        pts.sort(key=lambda r: float(r["x"]))
        j = STYLE_INDEX[arm]
        ax.plot([100 * float(r["x"]) for r in pts], [float(r["mean"]) for r in pts],
                marker=MARKERS[j], linestyle=LINES[j], markersize=3.3, linewidth=1.25,
                color=COLOURS[j], label=LABEL[arm])
    ax.set_xlabel("State quorum (%)")
    ax.set_ylabel("Timely certification (%)")
    ax.set_ylim(-3, 103)
    levels = sorted({100 * float(r["x"]) for r in curve if r["axis"] == "quorum_ratio"})
    ax.set_xticks(levels)
    ax.set_xticklabels([f"{x:g}" for x in levels], fontsize=7)
    ax.grid(alpha=.18, linestyle=":")
    ax.legend(loc="lower left", frameon=True, framealpha=.9, edgecolor=".8",
              handlelength=1.2, columnspacing=.7, ncol=2, fontsize=6)


def panel_b(ax, curve):
    for arm in ORDER:
        pts = [r for r in curve if r["axis"] == "spacing"
               and r["arm"] == arm and r["metric"] == "certification"]
        pts.sort(key=lambda r: float(r["x"]))
        j = STYLE_INDEX[arm]
        ax.plot([float(r["x"]) for r in pts], [float(r["mean"]) for r in pts],
                marker=MARKERS[j], linestyle=LINES[j], markersize=3.3, linewidth=1.25,
                color=COLOURS[j], label=LABEL[arm])
    ax.set_xlabel("Longitudinal spacing scale")
    ax.set_ylabel("Timely certification (%)")
    ax.set_ylim(-3, 103)
    ax.set_xticks([0.8, 0.9, 1.0, 1.1, 1.2])
    ax.grid(alpha=.18, linestyle=":")
    ax.legend(loc="lower left", frameon=True, framealpha=.9, edgecolor=".8",
              handlelength=1.2, columnspacing=.7, ncol=2, fontsize=6)


def panel_c(ax, cs):
    """Joint frequency at one-state resolution: deficit -6..6 against gain 0..2."""
    cells_ = [(c, i) for c in cs if not c["spread"] for i in range(4)]
    deficits = sorted({int(c["d"][i]) for c, i in cells_})
    counts = {(d, g): 0 for d in deficits for g in (0, 1, 2)}
    for c, i in cells_:
        counts[(int(c["d"][i]), int(c["g"][i]))] += 1
    m = max(counts.values())
    for xi, d in enumerate(deficits):
        for g in (0, 1, 2):
            v = counts[(d, g)]
            ax.add_patch(Rectangle((xi - .5, g - .5), 1, 1,
                                   facecolor=plt.cm.Blues(0.05 + 0.85 * v / m),
                                   edgecolor="white", linewidth=.7))
            ax.text(xi, g, str(v), ha="center", va="center", fontsize=5.4,
                    color="white" if v > 0.55 * m else ("#8a8a8a" if v == 0 else "#1a1a1a"))
            if 0 < d <= g:
                ax.add_patch(Rectangle((xi - .44, g - .44), .88, .88, fill=False,
                                       edgecolor=OUTLINE, linewidth=1.2, zorder=5))
    ax.set_xlim(-.5, len(deficits) - .5)
    ax.set_ylim(-.5, 2.5)
    ticks = [i for i, d in enumerate(deficits) if d % 2 == 0]
    ax.set_xticks(ticks, [str(deficits[i]) for i in ticks])
    ax.tick_params(axis="x", labelsize=7)
    ax.set_yticks([0, 1, 2], ["0", "1", "2"])
    ax.set_xlabel("Quorum deficit of the reference (states)")
    ax.set_ylabel("Candidate gain (states)")
    for s_ in ax.spines.values():
        s_.set_visible(False)
    ax.tick_params(length=0)


def panel_d(ax, cs):
    qs = (10.0, 13.0, 16.0)
    alphas = (2.60, 2.70, 2.80)
    cells_ = {}
    for c in cs:
        if c["axis"] not in ("base", "quorum_ratio", "exponent", "joint"):
            continue
        key = (c["q"], c["alpha"])
        if key[0] in qs and key[1] in alphas:
            if key in cells_:
                raise SystemExit(f"duplicate quorum-channel cell {key}")
            cells_[key] = c
    if len(cells_) != 9:
        raise SystemExit(f"expected 9 quorum-channel cells, found {len(cells_)}")
    vals = {}
    for (q, alpha), c in cells_.items():
        tce = sum(1 for i in range(4) if c["d"][i] <= 0) / 4
        opp = sum(1 for i in range(4) if 0 < c["d"][i] <= c["g"][i])
        vals[(q, alpha)] = (tce, opp)
    for xi, alpha in enumerate(alphas):
        for yi, q in enumerate(qs):
            tce, opp = vals[(q, alpha)]
            ax.add_patch(Rectangle((xi - .5, yi - .5), 1, 1,
                                   facecolor=plt.cm.Blues(0.06 + 0.80 * tce),
                                   edgecolor="white", linewidth=1.1))
            ax.text(xi, yi + .09, f"{100 * tce:.0f}%", ha="center", va="center",
                    fontsize=7, color="white" if tce > .6 else "#1a1a1a")
            ax.text(xi, yi - .18, f"{opp}", ha="center", va="center", fontsize=6.5,
                    color="white" if tce > .6 else "#3a3a3a")
            if opp:
                ax.add_patch(Rectangle((xi - .44, yi - .44), .88, .88, fill=False,
                                       edgecolor=OUTLINE, linewidth=1.3, zorder=5))
    ax.set_xlim(-.5, 2.5)
    ax.set_ylim(-.5, 2.5)
    ax.set_xticks(range(3), [f"{a:.2f}" for a in alphas])
    ax.set_yticks(range(3), [f"{q:.0f}" for q in qs])
    ax.set_xlabel("Path-loss exponent")
    ax.set_ylabel("State quorum (states)")
    for s in ax.spines.values():
        s.set_visible(False)
    ax.tick_params(length=0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=ROOT / "paper" / "figures")
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)

    curve, rounds = checked()
    cs = cells(rounds)

    plt.rcParams.update({"font.family": "serif", "font.size": 8, "axes.labelsize": 8,
                         "pdf.fonttype": 42, "ps.fonttype": 42, "legend.fontsize": 6})

    specs = [("a_quorum", panel_a, (3.3, 2.5)), ("b_spacing", panel_b, (3.3, 2.5)),
             ("c_deficit_gain", panel_c, (3.3, 2.5)), ("d_grid", panel_d, (3.3, 2.5))]
    for name, fn, size in specs:
        fig, ax = plt.subplots(figsize=size)
        fn(ax, curve) if name.startswith(("a", "b")) else fn(ax, cs)
        fig.tight_layout()
        for ext in ("pdf", "png"):
            fig.savefig(args.out / f"fig7_{name}.{ext}", dpi=300, bbox_inches="tight")
        plt.close(fig)

    fig, axes = plt.subplots(2, 2, figsize=(7.0, 5.3))
    panel_a(axes[0][0], curve)
    panel_b(axes[0][1], curve)
    panel_c(axes[1][0], cs)
    panel_d(axes[1][1], cs)
    for ax, letter in zip(axes.ravel(), "abcd"):
        ax.set_title(f"({letter})", fontsize=9, loc="left", pad=4)
    fig.tight_layout(h_pad=1.6, w_pad=1.2)
    for ext in ("pdf", "png"):
        fig.savefig(args.out / f"fig7_group.{ext}", dpi=300, bbox_inches="tight")
    plt.close(fig)
    print("wrote fig7_a_quorum, fig7_b_spacing, fig7_c_deficit_gain, fig7_d_grid, fig7_group")


if __name__ == "__main__":
    main()
