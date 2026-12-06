"""Repeatable paired-seed sweeps for Direct, Aggregation, and Quorum baselines.

Outputs are application-byte discrete-event model results, not real V2X measurements.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import statistics
import sys
from collections import defaultdict
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "src"))
from macc_platoon.simulation import Scenario, run_trial  # noqa: E402


def write_csv(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        return
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def ci95(values: list[float]) -> float | None:
    if len(values) < 2:
        return None
    return round(1.96 * statistics.stdev(values) / math.sqrt(len(values)), 6)


def sweep(sizes: list[int], seeds: list[int], output: Path,
          *, speed_dispersion_mps: float = 1.2,
          mobility_link_weight: float = 0.0) -> tuple[Path, Path]:
    if not seeds or not sizes:
        raise ValueError("Need nonempty sizes and seeds")
    if any(n < 4 for n in sizes):
        raise ValueError("Every platoon size must be at least 4")
    rows: list[dict] = []
    groups: dict[tuple[int, str], list[dict]] = defaultdict(list)
    for n in sizes:
        for seed in seeds:
            # All protocols use the same generated vehicle state messages for
            # a given (n, seed). Channel drop draws are reproducible per run,
            # but packet ordering differs between protocols.
            for strategy in ("direct", "aggregation", "quorum", "adaptive"):
                cfg = Scenario(strategy=strategy, seed=seed, n_vehicles=n,
                               committee_size=min(7, n),
                               speed_dispersion_mps=speed_dispersion_mps,
                               mobility_link_weight=mobility_link_weight)
                summary = run_trial(cfg)["summary"]
                if strategy == "direct":
                    success = summary["direct_delivery_ratio"] >= cfg.min_coverage
                else:
                    success = summary["report_delivered"]
                row = {
                    "strategy": strategy,
                    "n_vehicles": n,
                    "seed": seed,
                    "total_bytes": summary["total_bytes"],
                    "v2v_bytes": summary["v2v_bytes"],
                    "v2i_uplink_bytes": summary["v2i_uplink_bytes"],
                    "v2i_downlink_bytes": summary["v2i_downlink_bytes"],
                    "channel_airtime_model_ms": round(
                        summary["v2v_airtime_ms"] + summary["v2i_airtime_ms"], 6),
                    "input_signed_message_bytes": summary["input_signed_message_bytes"],
                    "aggregation_input_bytes": summary["aggregation_input_bytes"],
                    "aggregate_report_payload_bytes":
                        summary["aggregate_report_payload_bytes"],
                    "aggregate_report_wire_bytes": summary["aggregate_report_wire_bytes"],
                    "aggregate_payload_reduction_ratio":
                        summary["aggregate_payload_reduction_ratio"],
                    "committee_proposal_bytes": summary["committee_proposal_bytes"],
                    "signed_vote_bytes": summary["signed_vote_bytes"],
                    "source_messages_delivered_count":
                        summary["source_messages_delivered_count"],
                    "source_message_delivery_ratio":
                        summary["source_message_delivery_ratio"],
                    "delivery_success": int(success),
                    "report_delivered": int(summary["report_delivered"]),
                    "direct_ack_count": summary["direct_ack_count"],
                    "emergency_delivered_count": summary["emergency_delivered_count"],
                    "emergency_first_receive_ms": summary["emergency_first_receive_ms"],
                    "committee_selection_policy": summary["committee_selection_policy"],
                    "committee_selection_adaptive": summary["committee_selection_adaptive"],
                    "mobility_speed_dispersion_mps": summary["mobility_speed_dispersion_mps"],
                    "mobility_link_weight": summary["mobility_link_weight"],
                    "backup_sync_bytes": summary["backup_sync_bytes"],
                    "backup_sync_validated": summary["backup_sync_validated"],
                    "backup_triggered": summary["backup_triggered"],
                    "emergency_attempt_count": summary["emergency_attempt_count"],
                    "report_acknowledged": summary["report_acknowledged"],
                    "committee_members": "|".join(summary["committee_members"]),
                    "leader_id": summary["leader_id"],
                    "primary_id": summary["primary_id"],
                    "backup_id": summary["backup_id"],
                    "fault_bound_f": summary["fault_bound_f"],
                    "quorum": summary["quorum"],
                    "certified_vote_count": summary["certified_vote_count"],
                    "certificate_verified_by_rsu": summary["certificate_verified_by_rsu"],
                    "consensus_rejected_vote_count": summary["consensus_rejected_vote_count"],
                    "lost_packets": summary["lost_packets"],
                    "status": summary["measurement_status"],
                }
                rows.append(row)
                groups[(n, strategy)].append(row)

    # Paired same-seed savings relative to Direct. Negative means more bytes.
    direct_by_key = {
        (r["n_vehicles"], r["seed"]): r
        for r in rows if r["strategy"] == "direct"
    }
    for row in rows:
        direct = direct_by_key[(row["n_vehicles"], row["seed"])]
        row["total_bytes_saving_vs_direct"] = round(
            1.0 - row["total_bytes"] / direct["total_bytes"], 6)
        row["v2i_uplink_saving_vs_direct"] = round(
            1.0 - row["v2i_uplink_bytes"] / direct["v2i_uplink_bytes"], 6)

    samples_path = output / "sweep_samples.csv"
    aggregates_path = output / "sweep_summary.csv"
    write_csv(samples_path, rows)

    aggregates: list[dict] = []
    for (n, strategy), values in sorted(groups.items()):
        total = [float(r["total_bytes"]) for r in values]
        airtime = [float(r["channel_airtime_model_ms"]) for r in values]
        total_savings = [float(r["total_bytes_saving_vs_direct"]) for r in values]
        uplink_savings = [float(r["v2i_uplink_saving_vs_direct"]) for r in values]
        source_ratios = [float(r["source_message_delivery_ratio"]) for r in values]
        aggregates.append({
            "strategy": strategy,
            "n_vehicles": n,
            "runs": len(values),
            "mean_total_bytes": round(statistics.mean(total), 4),
            "ci95_total_bytes": ci95(total),
            "mean_model_airtime_ms": round(statistics.mean(airtime), 6),
            "ci95_model_airtime_ms": ci95(airtime),
            "mean_total_bytes_saving_vs_direct": round(
                statistics.mean(total_savings), 6),
            "ci95_total_bytes_saving_vs_direct": ci95(total_savings),
            "mean_v2i_uplink_saving_vs_direct": round(
                statistics.mean(uplink_savings), 6),
            "mean_source_delivery_ratio": round(
                statistics.mean(source_ratios), 6),
            "backup_trigger_rate": round(statistics.mean(
                float(x["backup_triggered"]) for x in values), 6),
            "mean_backup_sync_bytes": round(statistics.mean(
                float(x["backup_sync_bytes"]) for x in values), 4),
            "delivery_success_rate": round(
                statistics.mean(float(r["delivery_success"]) for r in values), 6),
            "status": "SYNTHETIC_DISCRETE_EVENT_MODEL",
        })
    write_csv(aggregates_path, aggregates)
    manifest = {
        "description": "Application-byte model outputs, NOT SUMO/ns-3/real V2X.",
        "sizes": sizes,
        "seeds": seeds,
        "strategies": ["direct", "aggregation", "quorum", "adaptive"],
        "speed_dispersion_mps": speed_dispersion_mps,
        "mobility_link_weight": mobility_link_weight,
        "paired_comparison": "Direct/aggregation/quorum share state-message seed per (size, seed); packet ordering differs.",
        "model_assumptions": "See docs/ASSUMPTIONS_AND_LIMITS.md and docs/BASELINE_DIRECT_AGGREGATION.md",
    }
    output.mkdir(parents=True, exist_ok=True)
    (output / "experiment_manifest.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8")
    return samples_path, aggregates_path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sizes", type=int, nargs="+", default=[5, 10, 20, 40])
    parser.add_argument("--seeds", type=int, nargs="+", default=[1, 2, 3, 4, 5])
    parser.add_argument("--output-dir", type=Path, default=PROJECT / "results")
    parser.add_argument("--speed-dispersion", type=float, default=1.2)
    parser.add_argument("--mobility-link-weight", type=float, default=0.0)
    args = parser.parse_args()
    sample, aggregate = sweep(
        args.sizes, args.seeds, args.output_dir,
        speed_dispersion_mps=args.speed_dispersion,
        mobility_link_weight=args.mobility_link_weight,
    )
    print("Wrote", sample, "and", aggregate)


if __name__ == "__main__":
    main()
