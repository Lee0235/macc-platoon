#!/usr/bin/env python3
"""Stage 5 standalone entry point; additive alongside existing run_demo.py."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .. import __version__
from .experiments import STRATEGIES, export, paired_total_savings, run_experiment
from .scenarios import PRESETS, config_from_json, scenario


def main(argv=None):
    p = argparse.ArgumentParser(
        description="MACC Stage 5 discrete-event network + dynamic platoon experiments")
    p.add_argument("--scenario", choices=PRESETS, default="nominal")
    p.add_argument("--strategies", nargs="+", choices=STRATEGIES,
                   default=list(STRATEGIES))
    p.add_argument("--seeds", nargs="+", type=int, default=[42])
    p.add_argument("--rounds", type=int, default=4)
    p.add_argument("--vehicles", type=int, default=20)
    p.add_argument("--config-json", type=Path, help="overrides scenario preset")
    p.add_argument("--out-dir", type=Path, default=Path("results/stage5"))
    p.add_argument("--packets", action="store_true",
                   help="also export each transmission attempt")
    args = p.parse_args(argv)
    if args.config_json:
        with args.config_json.open("r", encoding="utf-8") as file:
            cfg = config_from_json(json.load(file))
    else:
        cfg = scenario(args.scenario, args.seeds[0], args.rounds, args.vehicles)
    runs, rows, packets = run_experiment(
        cfg, tuple(args.strategies), tuple(args.seeds),
        args.scenario, args.packets)
    paths = export(args.out_dir, runs, rows, packets, args.scenario)
    summary = paired_total_savings(rows)
    print(json.dumps({
        "version": __version__, "scenario": args.scenario, "runs": len(runs),
        "files": paths, "direct_vs_adaptive": summary,
        "caveat": "Stage 5 research-grade application-layer discrete-event model, NOT SUMO/ns-3.",
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
