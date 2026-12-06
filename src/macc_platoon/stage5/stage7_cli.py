#!/usr/bin/env python3
"""Reproducible Stage 7 evidence recovery, codec cost and trace-driven studies."""
from __future__ import annotations

import argparse
import json
from dataclasses import replace
from pathlib import Path

from .codec_bench import calibrate
from .scenarios import PRESETS, scenario
from .stage7_experiments import (
    STAGE7_AXES, STAGE7_MODES, export_stage7, paired_ablations,
    run_stage7_matrix, stage7_means,
)


def main(argv=None):
    p = argparse.ArgumentParser(description="MACC-Platoon v0.6.0: Stage 7 evaluation")
    p.add_argument("--experiment", choices=("benchmark", "sweep", "calibrate"),
                   default="benchmark")
    p.add_argument("--scenario", choices=PRESETS, default="loss")
    p.add_argument("--vehicles", type=int, default=20)
    p.add_argument("--rounds", type=int, default=4)
    p.add_argument("--seeds", type=int, nargs="+", default=[1, 2, 3, 4, 5])
    p.add_argument("--modes", nargs="+", choices=STAGE7_MODES, default=list(STAGE7_MODES))
    p.add_argument("--fault-budget", type=int, default=1)
    p.add_argument("--radio-model", choices=("simple", "csma_approx", "trace"),
                   default="csma_approx")
    p.add_argument("--loss-model", choices=("iid", "gilbert_elliott"), default="iid")
    p.add_argument("--network-trace", type=str, default="")
    p.add_argument("--mobility-trace", type=str, default="")
    p.add_argument("--compression-us-per-kb", type=float, default=0)
    p.add_argument("--decompression-us-per-kb", type=float, default=0)
    p.add_argument("--codec-fixed-us", type=float, default=0)
    p.add_argument("--chunk-bytes", type=int, default=900)
    p.add_argument("--nack-rounds", type=int, default=2)
    p.add_argument("--nack-delay-ms", type=float, default=8)
    p.add_argument("--fallback-delay-ms", type=float, default=85)
    p.add_argument("--fixed-size", type=int, default=7)
    p.add_argument("--adaptive-min", type=int, default=4)
    p.add_argument("--adaptive-max", type=int, default=7)
    p.add_argument("--sweep-axis", choices=STAGE7_AXES)
    p.add_argument("--sweep-values", nargs="+", default=[])
    p.add_argument("--no-service-baselines", action="store_true")
    p.add_argument("--packets", action="store_true")
    p.add_argument("--iterations", type=int, default=60,
                   help="repetitions for host-calibrated zlib timing")
    p.add_argument("--out-dir", type=Path, default=Path("results/stage7/benchmark"))
    args = p.parse_args(argv)
    if args.experiment == "sweep" and (not args.sweep_axis or not args.sweep_values):
        p.error("sweep needs --sweep-axis and --sweep-values")
    cfg = replace(scenario(args.scenario, seed=args.seeds[0], rounds=args.rounds,
                           n_vehicles=args.vehicles),
                  fault_budget=args.fault_budget,
                  fixed_committee=args.fixed_size,
                  committee_min=args.adaptive_min, committee_max=args.adaptive_max,
                  radio_model=args.radio_model, loss_model=args.loss_model,
                  network_trace_path=args.network_trace,
                  mobility_trace_path=args.mobility_trace,
                  compression_us_per_kb=args.compression_us_per_kb,
                  decompression_us_per_kb=args.decompression_us_per_kb,
                  codec_fixed_us=args.codec_fixed_us,
                  recovery_chunk_bytes=args.chunk_bytes,
                  recovery_nack_rounds=args.nack_rounds,
                  recovery_nack_delay_ms=args.nack_delay_ms,
                  recovery_fallback_ms=args.fallback_delay_ms)
    if args.experiment == "calibrate":
        output = calibrate(cfg, iterations=args.iterations)
        args.out_dir.mkdir(parents=True, exist_ok=True)
        path = args.out_dir / "stage7_codec_calibration.json"
        path.write_text(json.dumps(output, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps({"calibration": output, "path": str(path)}, indent=2))
        return 0
    axis = args.sweep_axis if args.experiment == "sweep" else "none"
    values = tuple(args.sweep_values) if axis != "none" else ("base",)
    rows, runs, packets = run_stage7_matrix(
        cfg, seeds=tuple(args.seeds), modes=tuple(args.modes), axis=axis,
        values=values, scenario_name=args.scenario, packets=args.packets,
        baselines=not args.no_service_baselines)
    params = {"experiment": args.experiment, "config": cfg.public(),
              "seeds": args.seeds, "modes": args.modes,
              "axis": axis, "values": list(values),
              "service_baselines": not args.no_service_baselines}
    files = export_stage7(args.out_dir, cfg=cfg, rows=rows, runs=runs,
                          packets=packets, parameters=params)
    response = {"version": "0.6.0", "run_count": len(rows), "files": files,
                "condition_means": stage7_means(rows),
                "paired_ablations": paired_ablations(rows),
                "note": "No actual ns-3/field PHY execution. External trace is a "
                        "time-varying link profile, and CPU coefficients need calibration."}
    print(json.dumps(response, ensure_ascii=False, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
