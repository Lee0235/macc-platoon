#!/usr/bin/env python3
"""Redraw audited dense certification panels without changing the frozen driver."""
from pathlib import Path
import sys
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import tmc_generalization_dense as dense

ROOT = HERE.parent
RESULT = ROOT / 'results' / 'tmc_gen_dense_pilot'
OUT = ROOT / 'paper' / 'figures'


def main():
    root, plan = dense.checked(RESULT / 'plan.json')
    summary = dense.v1.load(root / 'summary' / 'summary.json')
    if not summary['eligible_for_export'] or not summary['reaudited'] or summary['plan_sha256'] != plan['plan_sha256']:
        raise ValueError('Complete re-audited results are required')
    curve_path = root / 'summary' / 'curve_data.csv'
    if dense.v1.checksum(curve_path) != summary['output_sha256']['curve_data.csv']:
        raise ValueError('Curve data differs from audited summary')
    curve = dense.v1.csv_rows(curve_path)
    plt.rcParams.update({'font.family': 'serif', 'font.size': 8, 'axes.labelsize': 8,
                         'pdf.fonttype': 42, 'ps.fonttype': 42, 'legend.fontsize': 6})
    for axis, (letter, xlabel) in dense.PANEL.items():
        values = dense.AXES[axis]
        categorical = axis == 'layout'
        xs = list(range(len(values))) if categorical else [x * 100 if axis == 'quorum_ratio' else x for x in values]
        fig, ax = plt.subplots(figsize=(3.3, 2.5))
        for arm in dense.ORDER:
            points = [next((r for r in curve if r['axis'] == axis and r['arm'] == arm
                            and r['metric'] == 'certification' and str(r['x']) == str(x)), None)
                      for x in values]
            if any(r is None or r['mean'] in ('', None) for r in points):
                raise ValueError('Missing audited panel point')
            j = dense.STYLE_INDEX[arm]
            ax.plot(xs, [float(r['mean']) for r in points], marker=dense.style.MARKERS[j],
                    linestyle='None' if categorical else dense.style.LINES[j], markersize=3.3,
                    linewidth=1.25, color=dense.style.COLOURS[j], label=dense.LABEL[arm])
        if categorical:
            ax.set_xticks(xs, ['Centered', 'Spread'])
        else:
            # Show at most five data-aligned labels, while retaining every measured marker.
            indices = sorted({round(i * (len(xs) - 1) / 4) for i in range(5)})
            ax.set_xticks([xs[i] for i in indices])
            ax.xaxis.set_major_formatter(FuncFormatter(lambda x, pos: f'{x:g}'))
        ax.set_xlabel(xlabel)
        ax.set_ylabel('Timely certification (%)')
        ax.set_ylim(-3, 103)
        ax.grid(alpha=.18, linestyle=':')
        ax.legend(loc='best', frameon=True, framealpha=.9, edgecolor='.8',
                  handlelength=1.2, columnspacing=.7, ncol=2, fontsize=6)
        fig.tight_layout()
        for ext in ('pdf', 'png'):
            fig.savefig(OUT / f'fig_gen_certification_{letter}_{axis}.{ext}', dpi=300, bbox_inches='tight')
        plt.close(fig)
    print('Updated 6 certification panels in PDF and PNG; all measured points retained.')


if __name__ == '__main__':
    main()
