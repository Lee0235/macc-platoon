"""Native runner for one forced-leader arm.

The online Stage 9.8 runner refuses to be used here on purpose: its strict
audit replays the selector, and a forced arm has no selector decision to
replay. Everything else -- staging, compiling, hashing, the ns-3 invocation --
is shared with Stage 9.8 so a 9.8.1 arm is the same protocol under the same
build.
"""
from __future__ import annotations
import hashlib
import json
import platform
import secrets
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from macc_platoon.stage98.cli import build as stage98_build, sources as stage98_sources
from macc_platoon.stage98.prepare import checksum, validate
from .audit import audit_forced
from .phy import summarise

SCHEMA = "macc_stage981_run_v1"


def dump(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                    encoding="utf8")


def build(ns3: Path, logdir: Path, *, replace: bool = True) -> dict:
    """Compile once per experiment; the binary hash is carried into every arm."""
    return stage98_build(Path(ns3), Path(logdir), replace=replace)


def normalise_plan(leader_plan: str) -> str:
    """A single name means "this candidate leads every round"."""
    parts = [part.strip() for part in leader_plan.split(",") if part.strip()]
    if len(parts) == 1:
        parts = parts * 4
    if len(parts) != 4:
        raise ValueError("leader plan needs one node name or four")
    return ",".join(parts)


def run(ns3: Path, inputs: Path, mobility: Path, out: Path, *, leader_plan: str,
        exponent: float, power: float = 27.0, channel: str = "baseline",
        shadow_seed: int = 1, radio_seed: int = 1, rng_run: int = 1,
        phy_trace: bool = True, assign_streams: int = 100, pcap: bool = False,
        fanout: str = "committee", transport: str = "compressed_broadcast",
        init_mode: str = "preflight", schedule: str = "spread",
        build_info: dict | None = None, audit: bool = True) -> dict:
    ns3 = Path(ns3).resolve(); inputs = Path(inputs).resolve()
    leader_plan = normalise_plan(leader_plan)
    mobility = Path(mobility).resolve(); out = Path(out).resolve()
    if out.exists() and any(out.iterdir()):
        raise RuntimeError(f"arm directory must be empty: {out}")
    native = out / "native"
    native.mkdir(parents=True, exist_ok=True)
    try:
        meta = validate(inputs, mobility)
        info = build_info or build(ns3, native)
        shutil.copy2(inputs / f"schedule_{schedule}.csv", native / "schedule_used.csv")
        token = secrets.token_hex(16)
        flags = dict(rounds=inputs / "initial_roles.csv", states=inputs / "states.csv",
                     keys=inputs / "test_only_keys.csv", mobility=mobility, out=native,
                     rsuX=int(meta["rsu_x_cm"]) / 100, rsuY=int(meta["rsu_y_cm"]) / 100,
                     seed=radio_seed, run=rng_run, txPowerDbm=power,
                     channelModel=channel, nakagamiM=1.5, shadowSeed=shadow_seed,
                     shadowSigmaDb=5.0, shadowRho=0.88, shadowStepMs=200.0,
                     pathLossExponent=exponent, chunkBytes=900, chunkGapMs=2,
                     signCostUs=50, verifyCostUs=90, pcap="true" if pcap else "false",
                     runToken=token, schedule=native / "schedule_used.csv",
                     initMode=init_mode, schedulePolicy=schedule,
                     preflightLeadMs=meta["preflight_lead_ms"],
                     preflightArpFanout=fanout, studyScheme="fixed", attack="none",
                     evidenceTransport=transport, compressCostUs=100,
                     decompressCostUs=30, nackMergeMs=6,
                     forceLeaderPlan=leader_plan, phyTrace="true" if phy_trace else "false",
                     assignStreams=assign_streams)
        argv = [str(ns3 / "ns3"), "run", "scratch/macc-stage98", "--no-build", "--",
                *(f"--{k}={v}" for k, v in flags.items())]
        completed = subprocess.run(argv, cwd=ns3, text=True, capture_output=True,
                                   errors="replace", timeout=1800)
        (native / "ns3_stdout.txt").write_text(completed.stdout, encoding="utf8")
        (native / "ns3_stderr.txt").write_text(completed.stderr, encoding="utf8")
        if completed.returncode:
            raise RuntimeError(f"native execution failed: {completed.returncode}")
        record = dict(schema=SCHEMA, host=platform.platform(), python=sys.version,
                      created_utc=datetime.now(timezone.utc).isoformat(),
                      run_token=token, ns3_version=info["version"],
                      run_returncode=0, binary_sha256=info["binary_sha256"],
                      source_sha256={s.name: checksum(s) for s in stage98_sources()},
                      input_sha256={n: checksum(inputs / n) for n in meta["files_sha256"]},
                      config=dict(leader_plan=leader_plan, path_loss_exponent=exponent,
                                  tx_power_dbm=power, channel_model=channel,
                                  shadow_seed=shadow_seed, radio_seed=radio_seed,
                                  rng_run=rng_run, phy_trace=phy_trace,
                                  assign_streams=assign_streams, pcap=pcap,
                                  preflight_arp_fanout=fanout, transport=transport,
                                  init_mode=init_mode, schedule=schedule),
                      command=argv, compile=info)
        dump(native / "stage981_run_record.json", record)
        summary = None
        if audit:
            # Aggregate first: the auditor falls back to the per-link table when
            # the raw frame trace is unavailable (a fresh clone).
            phy = summarise(native)
            summary = audit_forced(inputs, mobility, native, leader_plan=leader_plan)
            if phy:
                summary["phy"] = {k: v for k, v in phy.items() if k not in ("links", "drops")}
                summary["phy"]["link_count"] = len(phy["links"])
                summary["phy"]["drop_reasons"] = {row["reason"]: row["count"]
                                                  for row in phy["drops"]}
            dump(out / "study_result.json", summary)
        return dict(record=record, audit=summary, native=native)
    except BaseException as error:
        dump(native / "failure.json", dict(native_result_claimed=False, error=str(error)))
        raise
