"""Offline SVG chart from sweep_summary.csv.

matplotlib is an optional dependency and cannot be installed in every
environment (e.g. air-gapped sandboxes). This pure-standard-library script
reads ``results/sweep_summary.csv`` and writes a grouped bar chart as SVG,
so the visualization step of the workflow still produces an artifact.

Output label makes the modeling nature explicit: this is PROTOCOL-LEVEL
SIMULATION output, not SUMO/ns-3 or real RF measurements.
"""
from __future__ import annotations
import csv
import math
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]


def load_summary(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def build_svg(rows: list[dict], out: Path) -> None:
    # Strategy order follows the CSV's first-seen order so new strategies
    # (e.g. stage-4 `adaptive`) are plotted without editing this script.
    strategies: list[str] = []
    for r in rows:
        if r["strategy"] not in strategies:
            strategies.append(r["strategy"])
    sizes = sorted({int(r["n_vehicles"]) for r in rows})
    data = {(int(r["n_vehicles"]), r["strategy"]): float(r["mean_total_bytes"])
            for r in rows}

    W, H = 900, 560
    left, right = 70, 40
    top, bottom = 70, 90
    plot_w = W - left - right
    plot_h = H - top - bottom

    max_val = max(data.values())
    # log10 scale so direct/aggregation/quorum/adaptive are all visible
    lo, hi = 1.0, math.log10(max_val) + 0.15
    def y(val: float) -> float:
        return top + plot_h * (1 - (math.log10(max(val, 1)) - lo) / (hi - lo))

    palette = ["#2e7d32", "#1565c0", "#c62828", "#6a1b9a", "#ef6c00", "#00838f"]
    colors = {s: palette[i % len(palette)] for i, s in enumerate(strategies)}
    parts: list[str] = []
    parts.append(f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" '
                 f'viewBox="0 0 {W} {H}" font-family="Segoe UI, Arial, sans-serif">')
    parts.append(f'<rect width="{W}" height="{H}" fill="#ffffff"/>')
    parts.append(f'<text x="{W/2}" y="34" text-anchor="middle" font-size="20" '
                 f'font-weight="bold" fill="#222">MACC-Platoon v0.3 — Mean total '
                 f'transmitted bytes (log scale)</text>')
    parts.append(f'<text x="{W/2}" y="54" text-anchor="middle" font-size="12" '
                 f'fill="#c62828">Protocol-level discrete-event MODEL output — '
                 f'NOT SUMO/ns-3 or real RF measurement</text>')

    # Y gridlines (powers of 10)
    for exp in range(int(lo), int(hi) + 1):
        gy = y(10 ** exp)
        parts.append(f'<line x1="{left}" y1="{gy:.1f}" x2="{W-right}" y2="{gy:.1f}" '
                     f'stroke="#e0e0e0" stroke-width="1"/>')
        parts.append(f'<text x="{left-8}" y="{gy+4:.1f}" text-anchor="end" '
                     f'font-size="11" fill="#666">1e{exp}</text>')

    # axes
    parts.append(f'<line x1="{left}" y1="{top}" x2="{left}" y2="{top+plot_h}" '
                 f'stroke="#333" stroke-width="1.5"/>')
    parts.append(f'<line x1="{left}" y1="{top+plot_h}" x2="{W-right}" '
                 f'y2="{top+plot_h}" stroke="#333" stroke-width="1.5"/>')
    parts.append(f'<text x="{left-50}" y="{top+plot_h/2}" font-size="12" '
                 f'fill="#333" transform="rotate(-90 {left-50} {top+plot_h/2})" '
                 f'text-anchor="middle">mean total bytes</text>')

    group_w = plot_w / len(sizes)
    bar_w = min(38, group_w / (len(strategies) + 1))
    for gi, n in enumerate(sizes):
        gx = left + gi * group_w + group_w / 2
        parts.append(f'<text x="{gx}" y="{top+plot_h+22}" text-anchor="middle" '
                     f'font-size="13" fill="#333">n={n}</text>')
        for si, strat in enumerate(strategies):
            val = data.get((n, strat), 0.0)
            bx = gx - (len(strategies) * bar_w) / 2 + si * bar_w
            by = y(val)
            bh = top + plot_h - by
            parts.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w-4:.1f}" '
                         f'height="{bh:.1f}" fill="{colors[strat]}" '
                         f'stroke="#00000022" stroke-width="0.5"/>')
            if bh > 14:
                parts.append(f'<text x="{bx+(bar_w-4)/2:.1f}" y="{by-4:.1f}" '
                             f'text-anchor="middle" font-size="9" fill="#333">'
                             f'{val/1000:.1f}k</text>')

    # legend
    lx, ly = W - right - 230, top + 12
    for i, strat in enumerate(strategies):
        yy = ly + i * 22
        parts.append(f'<rect x="{lx}" y="{yy}" width="16" height="16" '
                     f'fill="{colors[strat]}"/>')
        parts.append(f'<text x="{lx+24}" y="{yy+13}" font-size="13" '
                     f'fill="#333">{strat}</text>')

    parts.append('</svg>')
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(parts), encoding="utf-8")
    print("Wrote", out)


def main() -> None:
    summary = PROJECT / "results" / "sweep_summary.csv"
    out = PROJECT / "figures" / "model_load.svg"
    if not summary.exists():
        raise SystemExit(f"Missing {summary}; run experiments/run_sweep.py first")
    build_svg(load_summary(summary), out)


if __name__ == "__main__":
    main()
