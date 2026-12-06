#!/usr/bin/env python3
"""Replicate the selection-opportunity measurements on independent mobility realisations.

Per family: rebuild the frozen four-round window, calibrate the reference over the
path-loss grid with a dedicated calibration seed, pick the interior work point by the
frozen rule, then run the six arms at that point with three validation seeds.

Run under WSL:
    python3 experiments/tmc_trace_replication.py --ns3-dir "$NS3_DIR" \
        --dense-plan results/dense/plan.json --manifest examples/traces/manifest.json \
        --out results/tmc_trace_replication
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(HERE))

from macc_platoon.stage982 import cli as native                    # noqa: E402
from macc_platoon.stage982.eval_inputs import prepare, read_trace   # noqa: E402
import tmc_supplement as v1                                        # noqa: E402

WINDOW_START = 3.5
STATE_QUORUM = 13
GRID = [round(2.45 + 0.05 * i, 2) for i in range(10)]     # 2.45 .. 2.90
CAL_SEED = 11
VAL_SEEDS = (1, 2, 3)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_csv(path: Path, rows) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def run_case(ns3, proto, info, inputs, mob, work, exponent, seed, plan, mode="fixed", gate=1800):
    if work.exists():
        shutil.rmtree(work)
    h = min(300, gate)
    native.run(ns3, inputs, mob, work, mode=mode,
               rng_run=seed, shadow_seed=seed, channel_model="baseline",
               path_loss_exponent=exponent,
               selector_switch_bytes=gate - h, selector_hysteresis_bytes=h,
               selector_gain_multiplier_bytes=24000, policy_seed=1,
               leader_plan=plan, build_info=info, **proto)
    det = json.loads((work / "native/stage982_strict_summary.json").read_text(encoding="utf8"))
    return [dict(round=r["round"] + 1, states=r["verified_timely_states"],
                 timely=int(bool(r["timely_certified_ack"])),
                 activation=r["activation_delivered_vehicles"]) for r in det["round_details"]]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ns3-dir", type=Path, required=True)
    ap.add_argument("--dense-plan", type=Path, required=True)
    ap.add_argument("--manifest", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=ROOT / "results/tmc_trace_replication")
    ap.add_argument("--replace", action="store_true")
    ap.add_argument("--only", default=None, help="comma separated family ids")
    args = ap.parse_args()
    out = args.out.resolve()
    if out.exists() and any(out.iterdir()):
        if not args.replace:
            raise SystemExit(f"{out} is not empty; pass --replace")
        shutil.rmtree(out)
    (out / "summary").mkdir(parents=True, exist_ok=True)

    dense = json.loads(args.dense_plan.read_text(encoding="utf8"))
    proto = dense["protocol"]
    ns3 = args.ns3_dir.resolve()
    build_info = native.build(ns3, out / "build")
    families = json.loads(Path(args.manifest).read_text(encoding="utf8"))
    if args.only:
        keep = set(args.only.split(","))
        families = [f for f in families if f["family_id"] in keep]

    (out / "plan.json").write_text(json.dumps(dict(
        window_start=WINDOW_START, state_quorum=STATE_QUORUM, grid=GRID,
        calibration_seed=CAL_SEED, validation_seeds=list(VAL_SEEDS),
        arms="reference, three forced fixed candidates, scheduled change",
        rule="interior points 0<rate<1; closest to 0.5; ties to the smaller exponent",
        families=[f["family_id"] for f in families],
        binary_sha256=build_info["binary_sha256"], ns3_version=build_info["version"],
        script_sha256=sha256(Path(__file__))), indent=2) + "\n", encoding="utf8")

    frows, crows, rrows = [], [], []
    for fam in families:
        tag = fam["family_id"]
        src = (ROOT / fam["mobility"]).resolve()
        frames = read_trace(src)
        win = out / "windows" / f"{tag}.csv"
        inputs = out / "inputs" / tag
        v1.make_window(frames, fam["starts"][0], 20, 1.0, 1.0, win)
        meta = prepare(win, inputs, start_s=WINDOW_START, seed=1, n=20,
                       state_quorum=STATE_QUORUM, collection_ms=80, deadline_ms=420,
                       layout="center")
        committee = meta["initial_members"]
        leader = meta["initial_leader"]
        target = max(m for m in committee if m != leader)
        print(f"{tag}: start={fam['starts'][0]:.1f}s committee={committee} leader={leader}", flush=True)

        curve = {}
        for n in GRID:
            try:
                rr = run_case(ns3, proto, build_info, inputs, win, out / "runs" / f"{tag}_cal_{n:.2f}",
                              n, CAL_SEED, None)
                rate = sum(x["timely"] for x in rr) / 4
                curve[n] = rate
                print(f"   cal n={n:.2f} rate={rate:.2f}", flush=True)
            except Exception as exc:                      # noqa: BLE001
                curve[n] = None
                print(f"   cal n={n:.2f} REJECTED {str(exc)[:60]}", flush=True)

        interior = [n for n, r in curve.items() if r is not None and 0 < r < 1]
        nstar = min(interior, key=lambda n: (abs(curve[n] - 0.5), n)) if interior else None
        rec = dict(family=tag, committee=";".join(committee), leader=leader,
                   start_s=fam["starts"][0], interior_points=";".join(f"{n:.2f}" for n in interior),
                   transition_exponent=f"{nstar:.2f}" if nstar else "none",
                   calibration=json.dumps({f"{n:.2f}": curve[n] for n in GRID}))
        if nstar is None:
            rec["status"] = "no interior work point"
            frows.append(rec)
            print("   -> no interior work point; validation skipped", flush=True)
            continue

        arms = [("reference", None), (f"fixed_{target}", [target] * 4),
                ("scheduled", [leader, leader, leader, target])]
        for m in committee:
            if m not in (leader, target):
                arms.append((f"fixed_{m}", [m] * 4))
        rec["status"] = "measured"
        for seed in VAL_SEEDS:
            for arm, plan in arms:
                try:
                    rr = run_case(ns3, proto, build_info, inputs, win,
                                  out / "runs" / f"{tag}_n{nstar:.2f}_s{seed}_{arm}",
                                  nstar, seed, plan)
                except Exception as exc:                  # noqa: BLE001
                    crows.append(dict(family=tag, exponent=nstar, seed=seed, arm=arm,
                                      audited=0, states="", timely="",
                                      note=str(exc)[:80]))
                    continue
                crows.append(dict(family=tag, exponent=nstar, seed=seed, arm=arm, audited=1,
                                  states=";".join(str(x["states"]) for x in rr),
                                  timely=";".join(str(x["timely"]) for x in rr), note=""))
                for x in rr:
                    rrows.append(dict(family=tag, exponent=nstar, seed=seed, arm=arm, **x))
        frows.append(rec)

    write_csv(out / "summary/families.csv", frows)
    if crows:
        write_csv(out / "summary/cases.csv", crows)
    if rrows:
        write_csv(out / "summary/rounds.csv", rrows)
    hashes = {p.name: sha256(p) for p in sorted((out / "summary").glob("*.csv"))}
    (out / "summary/summary.json").write_text(json.dumps(dict(
        families=len(frows), measured=sum(1 for r in frows if r["status"] == "measured"),
        cases=len(crows), round_records=len(rrows),
        binary_sha256=build_info["binary_sha256"], output_sha256=hashes), indent=2) + "\n",
        encoding="utf8")
    print(f"done: {len(frows)} families, {len(crows)} cases, {len(rrows)} round records", flush=True)


if __name__ == "__main__":
    main()
