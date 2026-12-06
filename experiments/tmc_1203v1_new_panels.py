#!/usr/bin/env python3
"""Render five additional panels for the 1203V1 revision.

Inputs are the current frozen results only:
  results/tmc_channel_full10/summary/{curve_data,run_metrics}.csv
  results/tmc_phase2_g10/diagnosis/curve_data.csv
  paper/fig4_data.csv (derived from results/stage981/counterfactual)

No simulation is run and no existing panel or paper source is modified.
Panel geometry, typography, colours and markers follow tmc_unified_figs.py,
tmc_channel_panels_export.py and tmc_six_panels_export.py.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from tmc_unified_figs import use_style

ROOT = Path(__file__).resolve().parent.parent
COLOURS = ["tab:blue", "tab:orange", "tab:green", "tab:red",
           "tab:purple", "tab:brown", "tab:pink"]
MARKERS = ["o", "s", "^", "D", "v", "P", "X"]
LINES = ["-", "--", "-.", ":", "-", "--", "-."]
CHANNEL = ROOT / "results" / "tmc_channel_full10" / "summary"
GATE = ROOT / "results" / "tmc_phase2_g10" / "diagnosis" / "curve_data.csv"
FIXED = ROOT / "paper" / "fig4_data.csv"

METHODS = ("fixed", "random", "distance", "probe", "score", "cost", "opportunity")
LABELS = {"fixed": "Fixed", "random": "Random", "distance": "Distance",
          "probe": "Probe", "score": "Score", "cost": "Cost",
          "opportunity": "Opportunity"}
CURVES = [
    (2.65, "cost", "Cost (2.65)", "tab:blue", "o", "-"),
    (2.70, "cost", "Cost (2.70)", "tab:green", "s", "-"),
    (2.75, "cost", "Cost (2.75)", "tab:purple", "^", "-"),
    (2.70, "opportunity", "Opportunity (2.70)", "tab:orange", "D", "-"),
    (2.70, "score", "Score (2.70)", "tab:brown", "v", "--"),
]


def rows(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf8") as f:
        return list(csv.DictReader(f))


def save(fig, out: Path, name: str) -> None:
    fig.tight_layout()
    for ext in ("pdf", "png"):
        fig.savefig(out / f"{name}.{ext}", dpi=300, bbox_inches="tight")
    plt.close(fig)


def legend(ax, ncol: int = 2) -> None:
    ax.legend(loc="best", frameon=True, framealpha=.9, edgecolor=".8",
              handlelength=1.2, columnspacing=.7, ncol=ncol, fontsize=6)


def channel_panels(out: Path) -> list[dict]:
    curve = rows(CHANNEL / "curve_data.csv")
    runs = rows(CHANNEL / "run_metrics.csv")
    if len(runs) != 70 or len({r["case_id"] for r in runs}) != 70:
        raise ValueError("Expected 70 unique current channel executions")
    if any(float(r["exponent"]) < 2.45 or float(r["exponent"]) > 2.90 for r in runs):
        raise ValueError("Channel range is not the current 2.45--2.90 grid")
    xs = sorted({float(r["x"]) for r in curve if r["group"] == "channel"})
    if len(xs) != 10:
        raise ValueError("Expected ten channel points")
    ticks = [2.5, 2.6, 2.7, 2.8, 2.9]

    # bytes_per_success is undefined when success_count is zero. The frozen
    # curve file leaves all such values blank; run_metrics retains the other 44.
    valid_runs = [r for r in runs if r["bytes_per_success"] != ""]
    if len(valid_runs) != 44 or any(float(r["success_count"]) == 0 for r in valid_runs):
        raise ValueError("Unexpected bytes-per-success support")
    by_key = {(float(r["exponent"]), r["mode"]): float(r["bytes_per_success"])
              for r in valid_runs}
    expected = {(float(r["x"]), r["method"]): float(r["mean"])
                for r in curve if r["metric"] == "bytes_per_round"}
    for r in valid_runs:
        key = (float(r["exponent"]), r["mode"])
        # In run_metrics, bytes_per_round stores the four-round execution
        # total under its historical column name (also used as such by the
        # generalization drivers). Recover the total before dividing by the
        # number of successful certifications.
        calc = 4 * float(r["bytes_per_round"]) / float(r["success_count"])
        if not math.isclose(by_key[key], calc, rel_tol=1e-12):
            raise ValueError(f"Bytes-per-success mismatch: {key}")
        if not math.isclose(4 * expected[key] / float(r["success_count"]), calc, rel_tol=1e-12):
            raise ValueError(f"Curve denominator mismatch: {key}")

    fig, ax = plt.subplots(figsize=(3.3, 2.5))
    for j, method in enumerate(METHODS):
        yy = [by_key.get((x, method), math.nan) for x in xs]
        ax.plot(xs, yy, marker=MARKERS[j], linestyle=LINES[j],
                markersize=3.3, linewidth=1.25, color=COLOURS[j],
                label=LABELS[method])
    ax.set_xlabel("Path-loss exponent")
    ax.set_ylabel("Socket bytes per success")
    ax.set_xticks(ticks)
    ax.grid(alpha=.18, linestyle=":")
    ax.set_ylim(bottom=0)
    legend(ax)
    save(fig, out, "fig_ch_panel_g_bytes_per_success")

    installed = {(float(r["x"]), r["method"]): float(r["mean"])
                 for r in curve if r["metric"] == "installed" and r["mean"] != ""}
    values = []
    for x in xs:
        group = [installed[(x, m)] for m in METHODS]
        if max(group) - min(group) > 1e-9:
            raise ValueError("Installed curves are no longer identical")
        values.append(group[0])
    fig, ax = plt.subplots(figsize=(3.3, 2.5))
    ax.plot(xs, values, color="tab:blue", marker="o", markersize=3.3,
            linewidth=1.25, label="All strategies")
    ax.set_xlabel("Path-loss exponent")
    ax.set_ylabel("Installed (%)")
    ax.set_xticks(ticks)
    ax.set_ylim(-3, 103)
    ax.grid(alpha=.18, linestyle=":")
    legend(ax, ncol=1)
    save(fig, out, "fig_ch_panel_h_installed")

    audit = []
    for r in valid_runs:
        audit.append({"panel": "bytes_per_success", "exponent": r["exponent"],
                      "method": r["mode"], "value": r["bytes_per_success"],
                      "support_successes": r["success_count"]})
    for x, value in zip(xs, values):
        audit.append({"panel": "installed", "exponent": x, "method": "all",
                      "value": value, "support_executions": 7})
    return audit


def gate_panels(out: Path) -> list[dict]:
    data = rows(GATE)
    gates = sorted({int(r["gate"]) for r in data})
    if gates != list(range(0, 1801, 200)):
        raise ValueError("Expected the current ten-point gate grid")
    lookup = {(float(r["exponent"]), r["mode"], int(r["gate"]), r["metric"]): r
              for r in data}
    ticks = [0, 400, 800, 1200, 1800]
    audit = []

    fig, ax = plt.subplots(figsize=(3.3, 2.5))
    for exp, mode, label, colour, marker, ls in CURVES:
        plot_gates = [1800] * len(gates) if mode == "score" else gates
        yy = []
        for g in gates:
            p = lookup[(exp, mode, 1800 if mode == "score" else g, "switch_rate")]
            if p["mean"] == "" or int(p["denominator_count"]) != 3:
                raise ValueError("Leader-change denominator is not three decisions")
            yy.append(float(p["mean"]) * 3 / 100)
            audit.append({"panel": "leader_changes", "exponent": exp, "mode": mode,
                          "gate": g, "value": yy[-1], "support_decisions": 3})
        ax.plot(plot_gates, yy, marker=marker, linestyle=ls, markersize=4,
                linewidth=1.4, color=colour, label=label)
    ax.set_xlabel(r"Switching threshold $G$")
    ax.set_ylabel("Leader changes")
    ax.set_xticks(ticks)
    ax.set_yticks([0, 1, 2, 3])
    ax.set_ylim(-.12, 3.25)
    ax.grid(alpha=.18, linestyle=":")
    legend(ax)
    save(fig, out, "fig_panel_g_leader_changes")

    fig, ax = plt.subplots(figsize=(3.3, 2.5))
    for exp, mode, label, colour, marker, ls in CURVES:
        plot_gates = [1800] * len(gates) if mode == "score" else gates
        xx, yy = [], []
        for g in gates:
            p = lookup[(exp, mode, 1800 if mode == "score" else g, "ranking_miss")]
            support = int(p["denominator_count"])
            if support == 0:
                if p["mean"] != "":
                    raise ValueError("Zero-support ranking miss must be blank")
                continue
            if support != 1:
                raise ValueError("This panel is annotated for one opportunity only")
            xx.append(1800 if mode == "score" else g)
            yy.append(float(p["mean"]))
            audit.append({"panel": "ranking_miss", "exponent": exp, "mode": mode,
                          "gate": g, "value": p["mean"], "support_opportunities": support})
        if xx:
            ax.plot(xx, yy, marker=marker, linestyle=ls, markersize=4,
                    linewidth=1.4, color=colour, label=label)
    ax.set_xlabel(r"Switching threshold $G$")
    ax.set_ylabel("Ranking-induced misses (%)")
    ax.set_xticks(ticks)
    ax.set_ylim(-3, 103)
    ax.grid(alpha=.18, linestyle=":")
    legend(ax)
    ax.text(.97, .30, "Blank: no observed opportunity\nShown: one opportunity",
            transform=ax.transAxes, ha="right", va="bottom", fontsize=6,
            bbox={"facecolor": "white", "edgecolor": ".8", "alpha": .9, "pad": 2})
    save(fig, out, "fig_panel_h_ranking_miss")
    return audit


def spatial_panel(out: Path) -> list[dict]:
    data = rows(FIXED)
    if len(data) != 45:
        raise ValueError("Expected 45 fixed-leader executions")
    vehicles = [f"V{i:03d}" for i in range(1, 21)]
    windows = ["t0258", "t0338", "t0418", "t0498", "t0578"]
    totals = {}
    supports = {}
    for wp in ("W0", "W1", "W2"):
        selected = [r for r in data if r["work_point"] == wp]
        if len(selected) != 15:
            raise ValueError(f"Unexpected execution count at {wp}")
        for r in selected:
            if r["window"] not in windows or r["candidate"] not in vehicles:
                raise ValueError("Unexpected fixed-leader execution identity")
        values = []
        supports[wp] = []
        for i, vehicle in enumerate(vehicles, start=1):
            # Leader state is local, so its raw miss count is not a coverage
            # failure. Exclude leader-run cells rather than plotting them as zero.
            cells = [(int(r[f"miss_{vehicle}"]), int(r[f"local_{vehicle}"]))
                     for r in selected if r["candidate"] != vehicle]
            if len(cells) not in (10, 15) or any(local >= 4 for _, local in cells):
                raise ValueError("Unexpected non-leader support or local leader state")
            values.append(sum(miss for miss, _ in cells))
            supports[wp].append(len(cells))
        totals[wp] = values
    if [sum(totals[w][5:16]) for w in ("W0", "W1", "W2")] != [0, 16, 74]:
        raise ValueError("Interior missing-state totals do not reproduce the paper")
    if [sum(totals[w]) for w in ("W0", "W1", "W2")] != [355, 508, 608]:
        raise ValueError("Overall missing-state totals do not reproduce the paper")

    fig, ax = plt.subplots(figsize=(3.3, 2.5))
    x = np.arange(20)
    width = .26
    names = {"W0": r"$W_{\mathrm{sat}}$", "W1": r"$W_{\mathrm{tra}}$",
             "W2": r"$W_{\mathrm{null}}$"}
    for j, wp in enumerate(("W0", "W1", "W2")):
        ax.bar(x + (j - 1) * width, totals[wp], width=width, color=COLOURS[j],
               alpha=.82, edgecolor=COLOURS[j], linewidth=.4, label=names[wp])
    ax.set_xlabel("Vehicle index")
    ax.set_ylabel("Missing vehicle-round cells")
    ax.set_xticks(x)
    ax.set_xticklabels([str(i) for i in range(1, 21)], fontsize=6)
    ax.set_ylim(0, 65)
    ax.set_yticks([0, 15, 30, 45, 60])
    ax.grid(axis="y", alpha=.18, linestyle=":")
    ax.set_axisbelow(True)
    legend(ax, ncol=3)
    save(fig, out, "fig6_d_spatial_missing")
    return [{"panel": "spatial_missing", "work_point": wp, "vehicle": i + 1,
             "value": value, "support_executions": supports[wp][i]}
            for wp, values in totals.items() for i, value in enumerate(values)]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=ROOT / "paper" / "figures")
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    use_style()
    audit = channel_panels(args.out) + gate_panels(args.out) + spatial_panel(args.out)
    audit_path = args.out / "1203V1_new_panels_data.csv"
    with audit_path.open("w", newline="", encoding="utf8") as f:
        fields = list(dict.fromkeys(key for record in audit for key in record))
        writer = csv.DictWriter(f, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(audit)
    sources = {
        "channel": str((CHANNEL / "run_metrics.csv").relative_to(ROOT)),
        "gate": str(GATE.relative_to(ROOT)),
        "fixed_leader": str(FIXED.relative_to(ROOT)),
        "panel_count": 5,
        "simulation_rerun": False,
        "ranking_miss_support": "one observed opportunity per shown point; zero-support points blank",
        "spatial_support": "10 or 15 non-leader executions per vehicle and work point, according to whether the vehicle is one of the three candidates; local leader cells excluded",
    }
    (args.out / "1203V1_new_panels_provenance.json").write_text(
        json.dumps(sources, indent=2) + "\n", encoding="utf8")
    print("Rendered five PDF/PNG panels and the plotted-value audit CSV.")


if __name__ == "__main__":
    main()
