"""Deterministic baseline experiments, raw-run exports and paired comparisons."""
from __future__ import annotations
import csv
import json
import math
from dataclasses import replace
from pathlib import Path
from statistics import mean, stdev
from .. import __version__
from .protocol import DynamicPlatoonSimulator

STRATEGIES = ("direct", "aggregation", "fixed", "adaptive")
COLUMNS = (
    "scenario", "strategy", "seed", "rounds", "tx_packets", "tx_bytes",
    "v2v_tx_bytes", "v2i_tx_bytes", "v2v_airtime_ms", "v2i_airtime_ms",
    "queue_delay_ms_total", "attempts_failed", "retransmissions",
    "report_delivered_rounds", "report_ack_rounds", "direct_delivered_messages",
    "direct_expected_messages", "direct_ack_messages", "source_coverage_rate",
    "emergency_generated", "emergency_delivered", "emergency_delivery_p95_ms",
    "report_latency_p50_ms", "report_latency_p95_ms", "report_latency_p99_ms",
    "invalid_votes_rejected", "invalid_certificates_rejected",
    "invalid_evidence_rejected", "replays_rejected", "committee_config_failures",
    "failover_count",
    "backup_validation_failures", "pending_packets", "pending_bytes",
    "pending_v2v_bytes", "pending_v2i_bytes",
    "total_generated_packets", "pending_events", "simulation_complete",
    "simulation_end_ms", "simulation_end_mode",
)


def run_experiment(config, strategies=STRATEGIES, seeds=(1, 2, 3, 4, 5),
                   scenario_name="custom", collect_packets=False) -> tuple[list, list, list]:
    runs = []
    rows = []
    packets = []
    for seed in seeds:
        for strategy in strategies:
            cfg = replace(config, seed=int(seed))
            engine = DynamicPlatoonSimulator(cfg, strategy)
            result = engine.run()
            runs.append(result)
            rows.append({key: (
                scenario_name if key == "scenario" else result.get(key)
            ) for key in COLUMNS})
            if collect_packets:
                packets.extend({
                    "strategy": strategy, "seed": seed, "scenario": scenario_name, **p
                } for p in engine.network.packet_records())
    return runs, rows, packets


def paired_total_savings(rows: list[dict], baseline="direct", candidate="adaptive"):
    """Per-seed pairs; 95% normal-approximation CI on savings fractions."""
    by_seed = {(row["seed"], row["strategy"]): row for row in rows}
    values = []
    for seed, strategy in sorted(by_seed):
        if strategy != baseline:
            continue
        a, b = by_seed[(seed, baseline)], by_seed.get((seed, candidate))
        if b is None:
            continue
        if not a["tx_bytes"]:
            continue
        values.append(1 - b["tx_bytes"]/a["tx_bytes"])
    if not values:
        return {"pairs": 0, "mean_fraction": None, "ci95_normal": None}
    average = mean(values)
    margin = 1.96*stdev(values)/math.sqrt(len(values)) if len(values)>1 else None
    return {
        "pairs": len(values), "mean_fraction": round(average, 6),
        "ci95_normal": None if margin is None else [
            round(average-margin, 6), round(average+margin, 6)
        ], "per_seed_fraction": [round(x, 6) for x in values],
        "note": "Application-level serialized TX byte comparison; negative means increased load. "
                "Unadjusted approximate normal CI, not a PHY confidence interval.",
    }


def export(out_dir: str | Path, runs: list, rows: list, packets: list,
           scenario_name: str):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    csv_path = out / f"{scenario_name}_summary.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows(rows)
    json_path = out / f"{scenario_name}_runs.json"
    with json_path.open("w", encoding="utf-8") as f:
        json.dump({
            "version": __version__, "status": "SIMULATION_ONLY",
            "scenario": scenario_name, "runs": runs,
            "paired_comparison": paired_total_savings(rows),
        }, f, ensure_ascii=False, indent=2)
    packet_path = None
    if packets:
        packet_path = out / f"{scenario_name}_packets.csv"
        with packet_path.open("w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(packets[0]))
            w.writeheader()
            w.writerows(packets)
    return [str(x) for x in (csv_path, json_path, packet_path) if x]
