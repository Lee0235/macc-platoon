#!/usr/bin/env python3
"""Committee placement and dispersion experiment (development evidence).

Six four-member layouts at one work point window, three path-loss exponents,
four fixed arms per layout and exponent. The reference arm keeps the leader
that the configuration exchange installs; each alternative is forced for all
four rounds so that the state count of that member is measured under its own
configuration.

Every case records whether the configuration was installed, the per-round
state count and the audit verdict, so that installation failure is an outcome
rather than a dropped sample.

Run under WSL from the repository root:
    python3 experiments/tmc_committee_span.py --ns3-dir "$NS3_DIR" \
        --dense-plan results/dense/plan.json --out results/tmc_committee_span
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

from macc_platoon.stage982 import cli as native          # noqa: E402
from macc_platoon.stage982.eval_inputs import prepare    # noqa: E402

WINDOW_START = 3.5
STATE_QUORUM = 13
DEADLINE_MS = 420
COLLECTION_MS = 80

LAYOUTS = [
    ("center_span1", ["V009", "V010", "V011", "V012"], "reference layout"),
    ("center_span2", ["V007", "V009", "V011", "V013"], "centroid held near the platoon centre"),
    ("center_span4", ["V005", "V009", "V013", "V017"], "centroid held near the platoon centre"),
    ("center_span6", ["V001", "V007", "V013", "V019"], "centroid held near the platoon centre"),
    ("front_span1", ["V001", "V002", "V003", "V004"], "front quarter, gaps of one vehicle"),
    ("rear_span1", ["V017", "V018", "V019", "V020"], "rear quarter, gaps of one vehicle"),
]
EXPONENTS = (2.60, 2.70, 2.80)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_csv(path: Path, rows, header) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(header))
        w.writeheader()
        w.writerows(rows)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ns3-dir", type=Path, required=True)
    ap.add_argument("--dense-plan", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=ROOT / "results/tmc_committee_span")
    ap.add_argument("--replace", action="store_true")
    args = ap.parse_args()
    out = args.out.resolve()
    if out.exists() and any(out.iterdir()) and not args.replace:
        raise SystemExit(f"{out} is not empty; pass --replace to overwrite")
    if out.exists() and args.replace:
        shutil.rmtree(out)
    (out / "summary").mkdir(parents=True, exist_ok=True)

    plan_path = args.dense_plan.resolve()
    plan = json.loads(plan_path.read_text(encoding="utf8"))
    proto = plan["protocol"]
    base = next(c for c in plan["cases"] if c["committee"] == ["V009", "V010", "V011", "V012"])
    mobil = (plan_path.parent / base["mobility"]).resolve()
    ns3 = args.ns3_dir.resolve()
    build_info = native.build(ns3, out / "build")

    grid = dict(window_start=WINDOW_START, state_quorum=STATE_QUORUM,
                collection_ms=COLLECTION_MS, deadline_ms=DEADLINE_MS,
                layouts=[dict(tag=t, members=m, note=n) for t, m, n in LAYOUTS],
                exponents=list(EXPONENTS), arms="reference plus one forced plan per alternative",
                mobility=str(mobil), mobility_sha256=sha256(mobil),
                binary_sha256=build_info["binary_sha256"], ns3_version=build_info["version"],
                script_sha256=sha256(Path(__file__)),
                note=("Development spatial evidence: one window of the development trace. "
                      "Installation failure is recorded as an outcome, not dropped."))
    grid_sha = hashlib.sha256(json.dumps(grid, sort_keys=True).encode()).hexdigest()
    grid["plan_sha256"] = grid_sha
    (out / "plan.json").write_text(json.dumps(grid, indent=2, ensure_ascii=False) + "\n", encoding="utf8")

    cases, rounds, install = [], [], []
    for tag, members, note in LAYOUTS:
        inp = out / "inputs" / tag
        meta = prepare(mobil, inp, start_s=WINDOW_START, seed=1, n=20,
                       state_quorum=STATE_QUORUM, collection_ms=COLLECTION_MS,
                       deadline_ms=DEADLINE_MS, layout="center", committee=members)
        leader = meta["initial_leader"]
        arms = [("reference", None, leader)] + [
            (f"forced_{m}", [m] * 4, m) for m in sorted(members) if m != leader]
        print(f"{tag}: committee={members} reference leader={leader}", flush=True)
        for alpha in EXPONENTS:
            for arm, forced, who in arms:
                run_dir = out / "runs" / f"{tag}_a{alpha:.2f}_{arm}"
                rec = dict(layout=tag, exponent=alpha, arm=arm, leader=who,
                           committee=";".join(members), rounds=4,
                           installed_rounds=0, certified_rounds=0, states="", status="",
                           audited=0)
                try:
                    native.run(ns3, inp, mobil, run_dir, mode="fixed",
                               rng_run=1, shadow_seed=1, channel_model="baseline",
                               path_loss_exponent=alpha,
                               selector_switch_bytes=1500, selector_hysteresis_bytes=300,
                               selector_gain_multiplier_bytes=24000,
                               policy_seed=1, leader_plan=forced,
                               build_info=build_info, **proto)
                    det = json.loads((run_dir / "native/stage982_strict_summary.json").read_text(encoding="utf8"))
                    rec["status"] = "audited"
                    rec["audited"] = 1
                    rec["installed_rounds"] = sum(1 for r in det["round_details"]
                                                  if r["activation_delivered_vehicles"] > 0)
                    rec["certified_rounds"] = sum(1 for r in det["round_details"]
                                                  if r["timely_certified_ack"])
                    rec["states"] = ";".join(str(int(r["verified_timely_states"]))
                                             for r in det["round_details"])
                    for r in det["round_details"]:
                        rounds.append(dict(layout=tag, exponent=alpha, arm=arm, leader=who,
                                           round=r["round"] + 1,
                                           activation=r["activation_delivered_vehicles"],
                                           states=r["verified_timely_states"],
                                           timely=int(bool(r["timely_certified_ack"])),
                                           certificate_sent=int(bool(r["certificate_sent"]))))
                except Exception as exc:                    # noqa: BLE001
                    rec["status"] = "audit_rejected: " + str(exc).split("Stage98 strict audit: ")[-1][:80]
                    rec["states"] = "NA"
                cases.append(rec)
                print(f"   a={alpha:.2f} {arm:12s} {rec['status'][:24]:24s} "
                      f"inst={rec['installed_rounds']} cert={rec['certified_rounds']} "
                      f"states={rec['states']}", flush=True)
        ok = [c for c in cases if c["layout"] == tag and c["audited"] == 1]
        install.append(dict(layout=tag, committee=";".join(members), reference_leader=leader,
                            members_total=len(members),
                            members_installable=len({c["leader"] for c in ok
                                                     if c["installed_rounds"] == 4}),
                            reference_installed_rounds=next(
                                (c["installed_rounds"] for c in cases
                                 if c["layout"] == tag and c["arm"] == "reference"), 0),
                            note=note))

    write_csv(out / "summary/cases.csv", cases, list(cases[0]))
    write_csv(out / "summary/rounds.csv", rounds, list(rounds[0]))
    write_csv(out / "summary/installability.csv", install, list(install[0]))
    hashes = {p.name: sha256(p) for p in sorted((out / "summary").glob("*.csv"))}
    (out / "summary/summary.json").write_text(json.dumps(
        dict(plan_sha256=grid_sha, binary_sha256=build_info["binary_sha256"],
             cases=len(cases), round_records=len(rounds),
             audited_cases=sum(c["audited"] for c in cases),
             audit_rejected=sum(1 for c in cases if not c["audited"]),
             output_sha256=hashes), indent=2) + "\n", encoding="utf8")
    print(f"wrote {len(cases)} cases and {len(rounds)} round records to {out}", flush=True)


if __name__ == "__main__":
    main()
