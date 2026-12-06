#!/usr/bin/env python3
"""Export the six channel-exponent subplots as standalone compact panels.

This is the channel counterpart of ``tmc_six_panels_export.py``.  It splits the
2x3 group figure ``tmc_channel_2x3.pdf`` into six single panels suitable for
re-assembly in LaTeX.  Every value is read from the frozen
``summary/curve_data.csv``; no experiment is re-run and no number is altered.
Colours, markers and line styles mirror ``tmc_supplement.plot()`` exactly.

Per the agreed panel spec:
  * compact size (3.3 x 2.5 in), not the full 10-inch group figure;
  * no in-figure ``(a)``--``(f)`` title -- add sub-captions in the paper;
  * no bottom ``Single source trace; no independent-trace CI`` footnote --
    state it once in the paper caption instead;
  * shared-style legend at the bottom, 4 columns, above the x label.

Usage (WSL / Linux, from the repository root):
    PYTHONPATH=$PWD/src python3 experiments/tmc_channel_panels_export.py \
        --plan results/tmc_channel_full9/plan.json --out paper/figures
"""
import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "src"))

import tmc_supplement as v1  # noqa: E402

# (letter, metric, y label, Chinese meaning, output stem)
PANELS = [
    ("a", "certification",   "Timely certification (%)",        "及时认证率",
     "fig_ch_panel_a_certification"),
    ("b", "collection",      "State collection (%)",            "状态收集率",
     "fig_ch_panel_b_collection"),
    ("c", "quorum",          "State quorum attained (%)",       "状态共识达成率",
     "fig_ch_panel_c_quorum"),
    ("d", "capped_delay",    "Capped completion delay (ms)",    "截断完成时延",
     "fig_ch_panel_d_capped_delay"),
    ("e", "bytes_per_round", "Socket bytes / round",            "每轮套接字字节数",
     "fig_ch_panel_e_bytes_per_round"),
    ("f", "switch_rate",     "Leader changes / decisions (%)",  "领导者切换率",
     "fig_ch_panel_f_switch_rate"),
]

# Same order as tmc_supplement.plot(): C0..C6 default cycle.
MARKERS = ["o", "s", "^", "D", "v", "P", "X"]
LINES = ["-", "--", "-.", ":", "-", "--", "-."]
COLOURS = ["tab:blue", "tab:orange", "tab:green", "tab:red",
           "tab:purple", "tab:brown", "tab:pink"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()

    # check_code=False: the Phase-2 patch intentionally changed selector/native
    # sources after this v0.1 plan was frozen; the design hash is still checked.
    root, plan = v1.checked_plan(args.plan, check_code=False)
    report = root / "summary"
    stats = v1.load(report / "summary.json")
    if stats["plan_sha256"] != plan["plan_sha256"]:
        raise SystemExit("summary does not match the frozen plan")
    if stats["incomplete"]:
        raise SystemExit("incomplete experiment; refusing to export panels")

    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({"font.family": "serif", "font.size": 8,
                         "axes.labelsize": 8, "pdf.fonttype": 42,
                         "ps.fonttype": 42, "legend.fontsize": 6})

    rows = v1.csv_rows(report / "curve_data.csv")
    channel = [r for r in rows if r.get("group") == "channel"
               and r.get("axis") == "exponent"]
    methods = [m for m in v1.METHODS
               if any(r["method"] == m and r["mean"] != "" for r in channel)]
    xs = sorted({float(r["x"]) for r in channel})
    # Every measured exponent is plotted; only round tenths are labelled so
    # the compact panel stays readable at either 9 or 10 data points.
    ticks = [x for x in xs if abs(x * 10 - round(x * 10)) < 1e-8]
    if len(ticks) < 3 or len(ticks) > 6:
        ticks = xs[::2]

    args.out.mkdir(parents=True, exist_ok=True)
    index = [
        "# Channel-exponent subplots (compact group-figure panels)",
        "",
        f"Source: `{args.plan}` — re-rendered from the frozen "
        "`summary/curve_data.csv`. No experiment re-run, no value altered. "
        "Colours, markers and line styles match `tmc_supplement.plot()`.",
        "",
        "Each file is one compact panel intended to be arranged into a single "
        "2x3 group figure in LaTeX. Panels have **no in-figure title** and "
        "**no footnote**: add the `(a)`--`(f)` sub-captions and the "
        "single-source-trace note in the paper itself.",
        "",
        f"All seven methods are drawn in every panel ({', '.join(v1.LABELS[m] for m in methods)}). "
        "The horizontal axis is the path-loss exponent: 9 measured points "
        "(2.50--2.90, step 0.05) with labels every 0.10.",
        "",
        "| Panel | Metric | 中文含义 | Files |",
        "|---|---|---|---|",
    ]

    for letter, metric, ylabel, cn, stem in PANELS:
        fig, ax = plt.subplots(figsize=(3.3, 2.5))
        handles, labels = [], []
        for j, method in enumerate(methods):
            sel = sorted((r for r in channel if r["metric"] == metric
                          and r["method"] == method and r["mean"] != ""),
                         key=lambda r: float(r["x"]))
            if not sel:
                continue
            x = [float(r["x"]) for r in sel]
            y = [float(r["mean"]) for r in sel]
            line, = ax.plot(x, y, marker=MARKERS[j], linestyle=LINES[j],
                            markersize=3.3, linewidth=1.25,
                            color=COLOURS[j], label=v1.LABELS[method])
            handles.append(line)
            labels.append(v1.LABELS[method])
            if all(r["ci_low"] != "" and r["ci_high"] != "" for r in sel):
                ax.fill_between(x, [float(r["ci_low"]) for r in sel],
                                [float(r["ci_high"]) for r in sel],
                                alpha=.10, color=line.get_color())

        ax.set_xlabel("Path-loss exponent")
        ax.set_ylabel(ylabel)
        ax.set_xticks(ticks)
        ax.grid(alpha=.18, linestyle=":")
        if ylabel.endswith("(%)"):
            ax.set_ylim(-3, 103)
        ax.legend(handles, labels, loc="best", frameon=True, framealpha=0.9,
                  edgecolor="0.8", handlelength=1.2, columnspacing=0.7,
                  ncol=2, fontsize=6)
        fig.tight_layout()

        for ext in ("pdf", "png"):
            fig.savefig(args.out / f"{stem}.{ext}", dpi=300,
                        bbox_inches="tight")
        plt.close(fig)
        index.append(
            f"| ({letter}) | `{metric}` | {cn} | "
            f"`{stem}.pdf` / `{stem}.png` |"
        )

    index += [
        "",
        "## Reading notes",
        "",
        "- One source trace and one RNG run: no independent-trace CI is claimed; "
        "state this once in the group caption.",
        "- `NA` gaps (e.g. `bytes_per_success` with no successful round) are "
        "left blank and never interpolated.",
    ]
    (args.out / "INDEX_channel.md").write_text("\n".join(index) + "\n",
                                               encoding="utf-8")
    print(f"Exported {len(PANELS)} channel panels (pdf+png) to {args.out}")
    print(f"Index: {args.out / 'INDEX_channel.md'}")


if __name__ == "__main__":
    main()
