#!/usr/bin/env python3
"""Export each Phase-II 2x3 subplot as a standalone, clearly labelled figure.

Reads the frozen diagnosis outputs of ``tmc_diagnosis.py`` (plan.json,
diagnosis/curve_data.csv, diagnosis/summary.json) and re-renders every panel
individually. No ns-3 run and no data mutation: the same lookup, NA-gap policy,
CI shading and series definitions as ``tmc_diagnosis.plot`` are reused, so the
standalone panels are pixel-for-pixel consistent with the composite figures.

Usage (WSL / Linux, from the repository root):
    PYTHONPATH=$PWD/src python3 experiments/tmc_phase2_panel_export.py \
        --plan results/tmc_phase2/plan.json
"""
import argparse
import math
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "src"))

import tmc_diagnosis as d   # noqa: E402  (frozen panel/series definitions)
import tmc_supplement as v1  # noqa: E402  (checked(), csv_rows(), checksum())

# Human-readable names used ONLY for standalone-file labelling; never for data.
GROUP_NAMES = {
    "gate_online": ("Gate sweep / online metrics", "在线门限扫描"),
    "gate_causal": ("Gate sweep / causal diagnosis", "因果诊断门限扫描"),
    "residency":   ("Residency ablation at n={alpha}", "驻留约束消融"),
}
METRIC_CN = {
    "certification": "及时认证率", "collection": "状态收集率",
    "switch_rate": "领导变更率", "capped_delay": "截断完成时延",
    "bytes_per_round": "每轮 socket 字节", "bytes_per_success": "每成功认证字节",
    "beneficial": "有益切换率", "harmful": "有害切换率",
    "opportunity_recall": "机会召回率", "ranking_miss": "排序遗漏率",
    "gate_miss": "门限遗漏率", "residency_miss": "驻留遗漏率",
    "oracle_gap": "路径 oracle 差距",
}
PANEL_LETTERS = "abcdef"


def build_groups(stats, spec):
    """Return (group_key, alpha_or_None, panels, series) exactly as plot() does."""
    alphas = spec["exponents"]
    groups = []
    main = [(a, m, f"{d.LABELS[m]} ({a:.2f})") for a in alphas
            for m in ("cost", "opportunity")]
    groups.append(("gate_online", None, d.ONLINE_PANELS, main))
    if not stats["online_only"] and stats["causal_complete_blocks"]:
        groups.append(("gate_causal", None, d.CAUSAL_PANELS, main))
        residency_panels = d.RESIDENCY_PANELS
    else:
        residency_panels = d.ONLINE_PANELS
    for a in alphas:
        series = [(a, m, d.LABELS[m]) for m in (*d.GATED, "fixed", "score")]
        groups.append(("residency", a, residency_panels, series))
    return groups


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", type=Path, required=True)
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
    plt.rcParams.update({"font.family": "serif", "font.size": 9,
                         "axes.labelsize": 9, "pdf.fonttype": 42,
                         "ps.fonttype": 42})

    rows = v1.csv_rows(report / "curve_data.csv")
    lookup = {(float(r["exponent"]), r["mode"], int(r["gate"]), r["metric"]): r
              for r in rows}
    spec = plan["diagnostic_design"]
    gates = spec["gates"]
    alphas = spec["exponents"]
    dest = root / "figures" / "panels"
    dest.mkdir(parents=True, exist_ok=True)

    notes = [f"Online blocks: {stats['online_complete_blocks']}/{stats['planned_blocks']}"]
    notes.append(f"Causal blocks: {stats['causal_complete_blocks']}/{stats['planned_blocks']}")
    if stats["source_clusters"] < 2:
        notes.append("Single source trace; no independent-trace CI")
    footnote = " | ".join(notes)

    index_lines = [
        "# Phase-II standalone subplots",
        "",
        f"Source: `{args.plan}` — {stats['online_complete_blocks']}/{stats['planned_blocks']} "
        f"online blocks, {stats['causal_complete_blocks']}/{stats['planned_blocks']} causal blocks. "
        "All curves are re-rendered from the frozen `diagnosis/curve_data.csv`; "
        "no experiment was re-run and no value was altered.",
        "",
        "| Group | Panel | Metric (axis) | 中文含义 | File |",
        "|---|---|---|---|---|",
    ]
    produced = 0

    for group_key, alpha, panels, series in build_groups(stats, spec):
        if group_key == "residency":
            group_en = GROUP_NAMES["residency"][0].format(alpha=f"{alpha:.2f}")
            group_cn = GROUP_NAMES["residency"][1] + f" n={alpha:.2f}"
            prefix = f"phase2_residency_{alpha:.2f}"
        else:
            group_en = GROUP_NAMES[group_key][0]
            group_cn = GROUP_NAMES[group_key][1]
            prefix = f"phase2_{group_key}"

        for i, (metric, ylabel) in enumerate(panels):
            letter = PANEL_LETTERS[i]
            fig, ax = plt.subplots(figsize=(6.4, 3.9))
            legend_entries = []
            for j, (a, mode, legend) in enumerate(series):
                real_gates = [1800] * len(gates) if mode in d.BASELINES else gates
                points = [lookup.get((a, mode, g, metric), {}) for g in real_gates]
                y = [float(p["mean"]) if p.get("mean", "") != "" else math.nan
                     for p in points]
                if not any(math.isfinite(v) for v in y):
                    continue
                line, = ax.plot(
                    gates, y,
                    marker=("o", "s", "^", "D", "v", "P", "X", "h")[j % 8],
                    linestyle=("-", "--", "-.", ":")[j % 4],
                    markersize=3.6, linewidth=1.3, label=legend,
                )
                legend_entries.append((legend, line))
                lo = [float(p["ci_low"]) if p.get("ci_low", "") != "" else math.nan
                      for p in points]
                hi = [float(p["ci_high"]) if p.get("ci_high", "") != "" else math.nan
                      for p in points]
                if any(math.isfinite(x) for x in lo):
                    ax.fill_between(gates, lo, hi, alpha=.09, color=line.get_color())
            ax.set_title(f"({letter}) {ylabel}\n{group_en}", fontsize=9, loc="left")
            ax.set_xlabel("Virtual switch gate (B)")
            ax.set_ylabel(ylabel)
            ax.grid(alpha=.18, linestyle=":")
            if ylabel.endswith("(%)"):
                ax.set_ylim(-3, 103)
            if not legend_entries:
                ax.text(.5, .5, "Undefined / no paired evidence",
                        transform=ax.transAxes, ha="center", va="center", fontsize=8)
            else:
                ax.legend(loc="upper center", bbox_to_anchor=(.5, -.22),
                          ncol=min(4, len(legend_entries)), frameon=False, fontsize=7.5)
            fig.text(.5, .012, footnote, ha="center", fontsize=7)
            fig.tight_layout(rect=(0, .10, 1, .90))

            stem = f"{prefix}_{letter}_{metric}"
            for ext in ("pdf", "png"):
                fig.savefig(dest / f"{stem}.{ext}", dpi=300, bbox_inches="tight")
            plt.close(fig)
            produced += 1
            index_lines.append(
                f"| {group_cn} | ({letter}) | `{ylabel}` | {METRIC_CN.get(metric, metric)} "
                f"| `{stem}.pdf` / `{stem}.png` |"
            )

    index_lines += [
        "",
        "## Interpretation notes",
        "",
        "- Horizontal axis is identical in every panel: virtual switch gate in bytes.",
        "- `NA` gaps are left blank and never interpolated; shaded bands are 95% CI where available.",
        "- Baseline series (Fixed / Random / Distance / Probe / Score) are horizontal references "
        "evaluated once at 1800 B, not seven independent runs.",
        "- Single source trace and one RNG run: no independent-trace confidence interval is claimed.",
    ]
    (dest / "INDEX.md").write_text("\n".join(index_lines) + "\n", encoding="utf-8")
    print(f"Exported {produced} standalone panels (pdf+png) to {dest}")
    print(f"Index: {dest / 'INDEX.md'}")


if __name__ == "__main__":
    main()
