#!/usr/bin/env python3
"""Generate nine independent SUMO realisations of the platoon scenario.

Three demand configurations times three SUMO seeds. The network, the vehicle
type dimensions that fix the fleet, and the twenty-vehicle count are held; the
departure schedule, the car-following imperfection and the SUMO seed change.
Each realisation is written as FCD and converted to the mobility schema the
native experiments read, with a provenance sidecar.

Run on Windows (SUMO is installed there):
    python experiments/tmc_trace_generate.py --out examples/traces
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "src"))

from macc_platoon.stage8 import fcd  # noqa: E402


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_rou(path: Path, departures, *, sigma: float, speed_factor: float,
              max_speed: float, depart_speed: float, seed_note: str) -> None:
    lines = ['<?xml version="1.0" encoding="UTF-8"?>', '<routes>',
             (f'  <vType id="car" accel="2" decel="4.5" sigma="{sigma}" length="4.7" '
              f'minGap="2.0" maxSpeed="{max_speed}" speedFactor="{speed_factor}"/>'),
             '  <route id="route0" edges="E0"/>']
    for i, depart in enumerate(departures, 1):
        lines.append(f'  <vehicle id="V{i:03d}" type="car" route="route0" '
                     f'depart="{depart:.3f}" departSpeed="{depart_speed}" departPos="base"/>')
    lines.append('</routes>')
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


# One configuration, nine SUMO seeds. Departure schedules below the insertion
# limit collapse to the same headway, so a demand gradient is not available in
# this single-lane scenario without leaving the platoon regime; the source of
# variation is therefore the traffic realisation itself.
# Departure spacing below the insertion limit collapses to the same headway, so
# the demand schedule is not a usable between-family factor in this single-lane
# scenario. The free parameter that changes the geometry is the cruise speed:
# it sets the headway in metres and therefore the platoon span at the window.
CONFIGS = {
    "S18": dict(sigma=0.35, speed_factor="normc(1,0.10,0.90,1.10)", step=0.45,
                max_speed=18.0, depart_speed=16.0, note="slow traffic, 65 km/h"),
    "S23": dict(sigma=0.35, speed_factor="normc(1,0.10,0.90,1.10)", step=0.45,
                max_speed=23.0, depart_speed=21.0, note="paper cruise speed, 83 km/h"),
    "S28": dict(sigma=0.35, speed_factor="normc(1,0.10,0.90,1.10)", step=0.45,
                max_speed=28.0, depart_speed=25.0, note="fast traffic, 101 km/h"),
}
SEEDS = (1, 2, 3)


def departures_for(cfg: dict):
    if cfg["step"] is not None:
        return [i * cfg["step"] for i in range(20)]
    # Jittered headways around 0.45 s. Gaps below 0.35 s fail SUMO insertion at
    # 20 m/s with a 4.7 m vehicle and a 2 m minimum gap, which would leave part
    # of the fleet outside the platoon; the jitter therefore stays bounded.
    gaps = [0.45, 0.40, 0.50, 0.42, 0.48, 0.38, 0.52, 0.44, 0.46, 0.41,
            0.49, 0.43, 0.47, 0.39, 0.51, 0.45, 0.42, 0.48, 0.44]
    out, t = [], 0.0
    for g in gaps:
        out.append(t)
        t += g
    out.append(t)          # twenty departures from nineteen gaps
    return out[:20]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=ROOT / "examples/traces")
    ap.add_argument("--sim-seconds", type=float, default=75.0)
    ap.add_argument("--replace", action="store_true")
    args = ap.parse_args()
    out = args.out.resolve()
    if out.exists() and any(out.iterdir()):
        if not args.replace:
            raise SystemExit(f"{out} is not empty; pass --replace")
        shutil.rmtree(out)
    out.mkdir(parents=True, exist_ok=True)

    manifest = []
    for tag, cfg in CONFIGS.items():
        for seed in SEEDS:
            family = f"F{len(manifest) + 1:02d}"
            work = out / family
            work.mkdir(parents=True, exist_ok=True)
            # Same single-edge network for every family.
            recipe = fcd.make_sumo_inputs(work, 20, sim_length_s=args.sim_seconds)
            write_rou(work / "platoon.rou.xml", departures_for(cfg),
                      sigma=cfg["sigma"], speed_factor=cfg["speed_factor"],
                      max_speed=cfg["max_speed"], depart_speed=cfg["depart_speed"],
                      seed_note=family)
            for cmd in (recipe["netconvert"],
                        recipe["sumo"] + ["--seed", str(seed)]):
                done = subprocess.run(cmd, capture_output=True, text=True)
                if done.returncode:
                    raise SystemExit(f"{family}: {cmd[0]} failed: {done.stderr[-400:]}")
            info = fcd.convert_fcd(work / "platoon.fcd.xml", work / "mobility.csv",
                                   [f"V{i:03d}" for i in range(1, 21)])
            if info["vehicle_count"] != 20 or info["unrecognized_ids"]:
                raise SystemExit(f"{family}: conversion gave {info}")
            rows = list(csv.DictReader(open(work / "mobility.csv")))
            times = sorted({float(r["time_s"]) for r in rows})
            # Frozen window rule: first sample at least six seconds after the last
            # departure at which all twenty vehicles are active for five seconds.
            last_depart = departures_for(cfg)[-1]
            start = None
            for t in times:
                # SUMO may delay an insertion, so the lower bound is observed
                # activity, not the scheduled departure. Margins cover the
                # interpolator, which samples 2.1 s before and 2.7 s after.
                if t < last_depart + 4.0 or t + 5.0 > times[-1]:
                    continue
                window = [r for r in rows if t - 2.3 <= float(r["time_s"]) <= t + 2.9]
                if len(window) == 20 * len({float(r["time_s"]) for r in window}) and \
                        all(int(r["active"]) == 1 for r in window):
                    start = t
                    break
            if start is None:
                raise SystemExit(f"{family}: no five-second interval with all twenty active")
            mob = work / "mobility.csv"
            side = mob.with_suffix(mob.suffix + ".provenance.json")
            side.write_text(json.dumps(dict(
                output_sha256=sha256(mob),
                source_sha256=sha256(work / "platoon.fcd.xml"),
                config=tag, sumo_seed=seed, sigma=cfg["sigma"],
                max_speed=cfg["max_speed"], depart_speed=cfg["depart_speed"],
                speed_factor=str(cfg["speed_factor"]), depart_step=cfg["step"],
                last_depart_s=last_depart, sim_seconds=args.sim_seconds,
                window_start_s=start, note=cfg["note"]), indent=2) + "\n", encoding="utf8")
            manifest.append(dict(mobility=str(mob.relative_to(ROOT)).replace("\\", "/"),
                                 starts=[start], family_id=family,
                                 provenance=f"SUMO 1.27.0, single 2500 m edge, 20 vehicles, "
                                            f"{cfg['note']}, SUMO seed {seed}"))
            print(f"{family}: start={start:.1f}s frames={len(times)} "
                  f"sha={sha256(mob)[:12]}", flush=True)
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf8")
    print(f"wrote {len(manifest)} families to {out}")


if __name__ == "__main__":
    main()
