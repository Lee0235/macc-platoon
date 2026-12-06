"""CLI: python -m macc_platoon --strategy quorum --output results/demo.json"""
from __future__ import annotations
import argparse
import csv
import json
from pathlib import Path
from .simulation import Scenario, run_trial

def main() -> None:
    p = argparse.ArgumentParser(description="MACC-Platoon Direct/Aggregation/Quorum protocol demo")
    p.add_argument("--strategy", choices=("direct", "aggregation", "leader", "quorum", "adaptive"),
                   default="quorum")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--vehicles", type=int, default=20)
    p.add_argument("--committee", type=int, default=7)
    p.add_argument("--emergencies", type=int, default=1)
    p.add_argument("--v2v-loss", type=float, default=0.0)
    p.add_argument("--v2i-loss", type=float, default=0.0)
    p.add_argument("--primary-failure", action="store_true")
    p.add_argument("--backup-sync-failure", action="store_true")
    p.add_argument("--speed-dispersion", type=float, default=1.2,
                   help="Synthetic previous-beacon speed variation, m/s")
    p.add_argument("--mobility-link-weight", type=float, default=0.0,
                   help="0 = legacy constant links; 1 = fully mobility-dependent links")
    p.add_argument("--emergency-max-retries", type=int, default=2)
    p.add_argument("--output", type=Path, default=None,
                   help="Write full JSON config, summary, packet trace and certificate")
    p.add_argument("--packets-csv", type=Path, default=None)
    args = p.parse_args()

    cfg = Scenario(strategy=args.strategy, seed=args.seed, n_vehicles=args.vehicles,
                   committee_size=args.committee, emergency_count=args.emergencies,
                   v2v_loss=args.v2v_loss, v2i_loss=args.v2i_loss,
                   primary_failure=args.primary_failure,
                   backup_sync_failure=args.backup_sync_failure,
                   speed_dispersion_mps=args.speed_dispersion,
                   mobility_link_weight=args.mobility_link_weight,
                   emergency_max_retries=args.emergency_max_retries)
    result = run_trial(cfg, with_packets=bool(args.output or args.packets_csv))
    print(json.dumps(result["summary"], ensure_ascii=False, indent=2))
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2),
                               encoding="utf-8")
        print(f"Full JSON saved: {args.output}")
    if args.packets_csv:
        args.packets_csv.parent.mkdir(parents=True, exist_ok=True)
        with args.packets_csv.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(
                f, fieldnames=("at_ms", "arrival_ms", "sender", "receiver", "kind",
                               "channel", "bytes", "airtime_ms", "queue_ms", "lost",
                               "link_success_probability", "effective_delivery_probability"))
            writer.writeheader()
            writer.writerows(result["packets"])
        print(f"Packet trace saved: {args.packets_csv}")
