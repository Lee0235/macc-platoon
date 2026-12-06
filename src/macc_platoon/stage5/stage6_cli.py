#!/usr/bin/env python3
"""Stage 6 same-f experiments: raw, lossless unicast, and one-hop broadcast."""
from __future__ import annotations

import argparse
import json
from dataclasses import replace
from pathlib import Path

from macc_platoon import __version__
from stage5.evidence_transport import STAGE6_MODES as MODES
from stage5.scenarios import PRESETS, scenario
from stage5.stage6_experiments import (
    SWEEP_AXES, export_stage6, paired_ablations, run_matrix,
)


def main(argv=None):
    parser = argparse.ArgumentParser(description="MACC-Platoon Stage 6 controlled experiments")
    parser.add_argument("--experiment", choices=("benchmark", "ablation", "sweep"),
                        default="benchmark")
    parser.add_argument("--scenario", choices=PRESETS, default="nominal")
    parser.add_argument("--vehicles", type=int, default=20)
    parser.add_argument("--rounds", type=int, default=4)
    parser.add_argument("--seeds", nargs="+", type=int, default=[1,2,3,4,5])
    parser.add_argument("--modes", nargs="+", choices=MODES, default=list(MODES))
    parser.add_argument("--fault-budget", type=int, default=1)
    parser.add_argument("--fixed-size", type=int, default=7)
    parser.add_argument("--adaptive-min", type=int, default=4)
    parser.add_argument("--adaptive-max", type=int, default=7)
    parser.add_argument("--sweep-axis", choices=SWEEP_AXES)
    parser.add_argument("--sweep-values", nargs="+", default=[])
    parser.add_argument("--packets", action="store_true")
    parser.add_argument("--out-dir", type=Path, default=Path("results/stage6/benchmark"))
    args = parser.parse_args(argv)
    if args.experiment == "sweep" and (not args.sweep_axis or not args.sweep_values):
        parser.error("sweep requires --sweep-axis and --sweep-values")
    cfg = replace(scenario(args.scenario, seed=args.seeds[0], rounds=args.rounds,
                           n_vehicles=args.vehicles),
                  fault_budget=args.fault_budget, fixed_committee=args.fixed_size,
                  committee_min=args.adaptive_min, committee_max=args.adaptive_max)
    include_service = args.experiment != "ablation"
    axis = args.sweep_axis if args.experiment == "sweep" else "none"
    values = tuple(args.sweep_values) if args.experiment == "sweep" else ("base",)
    rows, runs, packets = run_matrix(
        cfg, tuple(args.seeds), tuple(args.modes), scenario_name=args.scenario,
        axis=axis, values=values, include_service_baselines=include_service,
        collect_packets=args.packets)
    params = {
        "config": cfg.public(), "seeds": args.seeds, "modes": args.modes,
        "sweep_axis": axis, "sweep_values": list(values),
        "include_service_baselines": include_service,
    }
    files = export_stage6(args.out_dir, rows, runs, packets,
                          experiment=args.experiment, params=params)
    response = {
        "version": __version__, "experiment": args.experiment,
        "run_count": len(rows), "security_f": args.fault_budget,
        "files": files, "paired_ablations": paired_ablations(rows),
        "warning": "Direct/Aggregation lack consensus certificates. "
                   "TX bytes are application-layer simulated. Broadcast has no ARQ.",
    }
    print(json.dumps(response, ensure_ascii=False, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
