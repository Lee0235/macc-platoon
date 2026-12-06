#!/usr/bin/env python3
"""Export the six headline TMC subplots as standalone, labelled figures.

The six panels are selected per the review layout (Recommendation table):
  (a) certification        <- online gate sweep
  (b) capped_delay         <- online gate sweep
  (c) bytes_per_success    <- online gate sweep
  (d) opportunity_recall   <- causal gate sweep
  (e) gate_miss            <- causal gate sweep
  (f) oracle_gap           <- residency ablation at alpha = 2.70

Every curve is re-rendered from the frozen diagnosis/curve_data.csv whose
checksum is validated against the frozen summary.json. No ns-3 run, no data
mutation. The five curves are the recommended representatives:

  Cost (2.65), Cost (2.70), Cost (2.75), Opportunity (2.70), Score (2.70).

Score is a gated-independent baseline: it has a single value at gate=1800
and is drawn as a horizontal reference, exactly as in tmc_diagnosis.plot().

Usage (WSL / Linux, from the repository root):
    PYTHONPATH=$PWD/src python3 experiments/tmc_six_panels_export.py \
        --plan results/tmc_phase2/plan.json --out paper/figures
"""
import argparse
import math
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "src"))

import tmc_diagnosis as d   # noqa: E402
import tmc_supplement as v1  # noqa: E402

# (panel letter, metric, English title, Chinese meaning, source group)
PANELS = [
    ("a", "certification",     "Timely certification",     "及时认证率",     "online gate sweep"),
    ("b", "capped_delay",      "Capped completion delay",  "截断完成时延",   "online gate sweep"),
    ("c", "bytes_per_success", "Socket bytes / success",   "每成功认证字节", "online gate sweep"),
    ("d", "opportunity_recall","Opportunity recall",       "机会召回率",     "causal gate sweep"),
    ("e", "gate_miss",         "Gate-induced misses",      "门限遗漏率",     "causal gate sweep"),
    ("f", "oracle_gap",        "Path-oracle gap",          "路径 oracle 差距",
                               "residency ablation, alpha = 2.70"),
]

# (exponent, mode, legend, colour, marker, linestyle)
CURVES = [
    (2.65, "cost",        "Cost (2.65)",       "tab:blue",   "o", "-"),
    (2.70, "cost",        "Cost (2.70)",       "tab:green",  "s", "-"),
    (2.75, "cost",        "Cost (2.75)",       "tab:purple", "^", "-"),
    (2.70, "opportunity", "Opportunity (2.70)", "tab:orange", "D", "-"),
    (2.70, "score",       "Score (2.70)",      "tab:brown",  "v", "--"),
]

YLABEL = {
    "certification":      "Timely certification (%)",
    "capped_delay":       "Capped delay (ms)",
    "bytes_per_success":  "Payload per timely certification (bytes)",
    "opportunity_recall": "Recall (%)",
    "gate_miss":          "Threshold-induced misses (%)",
    "oracle_gap":         "Oracle gap (pp)",
}
STEM = {
    "a": "fig_panel_a_certification",
    "b": "fig_panel_b_capped_delay",
    "c": "fig_panel_c_bytes_per_success",
    "d": "fig_panel_d_opportunity_recall",
    "e": "fig_panel_e_gate_miss",
    "f": "fig_panel_f_oracle_gap",
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()

    root, plan = d.checked(args.plan)
    report = root / "diagnosis"
    stats = v1.load(report / "summary.json")
    if (stats["plan_sha256"] != plan["plan_sha256"] or
            stats["curve_sha256"] != v1.checksum(report / "curve_data.csv")):
        raise SystemExit("summary or curve data does not match the frozen design")
    if not stats["online_complete_blocks"]:
        raise SystemExit("no complete paired online block")

    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({"font.family": "serif", "font.size": 8,
                         "axes.labelsize": 8, "pdf.fonttype": 42,
                         "ps.fonttype": 42, "legend.fontsize": 6.5})

    rows = v1.csv_rows(report / "curve_data.csv")
    lookup = {(float(r["exponent"]), r["mode"], int(r["gate"]), r["metric"]): r
              for r in rows}
    gates = plan["diagnostic_design"]["gates"]
    # All measured gates are plotted; label at most five of them so the
    # compact panel stays readable at either 7 or 10 data points. Replace
    # the penultimate label with the endpoint rather than adding it, which
    # would crowd the last two labels together on a 3.3-inch panel.
    tick_gates = gates[::2] if len(gates) > 6 else gates
    if tick_gates[-1] != gates[-1]:
        tick_gates = [*tick_gates[:-1], gates[-1]]
    args.out.mkdir(parents=True, exist_ok=True)

    index = [
        "# Six headline TMC subplots (group-figure panels)",
        "",
        f"Source: `{args.plan}` — re-rendered from the frozen "
        "`diagnosis/curve_data.csv` (checksum verified). No experiment re-run, "
        "no value altered.",
        "",
        "Each file is one compact panel intended to be arranged into a single "
        "2x3 group figure in LaTeX. Panels have **no in-figure title** and "
        "**no footnote**: add the `(a)`--`(f)` sub-captions and the "
        "single-source-trace note in the paper itself.",
        "",
        "Five representative curves in every panel: Cost (2.65), Cost (2.70), "
        "Cost (2.75), Opportunity (2.70), Score (2.70). Score is a "
        "gate-independent baseline drawn as a horizontal reference.",
        "",
        "| Panel | Metric | 中文含义 | Source group | Files |",
        "|---|---|---|---|---|",
    ]

    for letter, metric, title, cn, group in PANELS:
        # Compact single-panel size for composing a 2x3 group figure in LaTeX.
        fig, ax = plt.subplots(figsize=(3.3, 2.5))
        for exp, mode, legend, colour, marker, ls in CURVES:
            # baselines have one value at gate=1800 -> horizontal reference
            real_gates = [1800] * len(gates) if mode in d.BASELINES else gates
            points = [lookup.get((exp, mode, g, metric), {}) for g in gates]
            y = [float(p["mean"]) if p.get("mean", "") != "" else math.nan
                 for p in points]
            if not any(math.isfinite(v) for v in y):
                continue
            ax.plot(gates, y, marker=marker, linestyle=ls, markersize=4,
                    linewidth=1.4, color=colour, label=legend)
            lo = [float(p["ci_low"]) if p.get("ci_low", "") != "" else math.nan
                  for p in points]
            hi = [float(p["ci_high"]) if p.get("ci_high", "") != "" else math.nan
                  for p in points]
            if any(math.isfinite(x) for x in lo):
                ax.fill_between(gates, lo, hi, alpha=.09, color=colour)

        # No in-figure title and no footnote: sub-captions and the single-trace
        # note are supplied by the paper, not by each standalone panel.
        ax.set_xlabel(r"Switching threshold $G$")
        ax.set_ylabel(YLABEL[metric])
        ax.set_xticks(tick_gates)
        ax.grid(alpha=.18, linestyle=":")
        if metric in ("certification", "opportunity_recall", "gate_miss"):
            ax.set_ylim(-3, 103)
        ax.legend(loc="best", frameon=True, framealpha=0.9,
                  edgecolor="0.8", handlelength=1.2, columnspacing=0.7,
                  ncol=2, fontsize=6)
        fig.tight_layout()

        stem = STEM[letter]
        for ext in ("pdf", "png"):
            fig.savefig(args.out / f"{stem}.{ext}", dpi=300, bbox_inches="tight")
        plt.close(fig)
        index.append(
            f"| ({letter}) | `{metric}` | {cn} | {group} | "
            f"`{stem}.pdf` / `{stem}.png` |"
        )

    index += [
        "",
        "## Reading notes",
        "",
        "- Horizontal axis is the switching threshold G on the scaled-score scale, not measured traffic.",
        "- `NA` gaps are left blank and never interpolated.",
        "- Single source trace and one RNG run: no independent-trace CI is claimed.",
    ]
    (args.out / "INDEX.md").write_text("\n".join(index) + "\n", encoding="utf-8")
    print(f"Exported {len(PANELS)} standalone figures (pdf+png) to {args.out}")
    print(f"Index: {args.out / 'INDEX.md'}")


if __name__ == "__main__":
    main()
