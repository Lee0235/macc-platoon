"""Stage 6: matched-fault-budget experiments, ablations and OAT sweeps.

Four service strategies are measured, but ONLY fixed/adaptive are comparable
under the same quorum-certificate security class. Direct and aggregation have
no committee certificate. Matched seeds are not a claim of identical packet
loss draws when protocols send different packet counts.
"""
from __future__ import annotations

import csv
import hashlib
import json
import math
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from statistics import mean, stdev

from macc_platoon import __version__
from .core import Config
from .evidence_transport import MODES
from .protocol import DynamicPlatoonSimulator

STRATEGIES = ("direct", "aggregation", "fixed", "adaptive")
SWEEP_AXES = ("vehicles", "v2v_loss", "v2i_loss", "v2v_mbps", "fault_budget",
              "coverage_min", "committee_min")
METRICS = (
    "tx_bytes", "proposal_tx_bytes", "v2v_tx_bytes", "v2i_tx_bytes",
    "tx_packets", "proposal_tx_packets", "report_delivered_rounds",
    "report_ack_rounds", "source_coverage_rate", "direct_delivered_messages",
    "retransmissions", "attempts_failed", "broadcasts_sent",
    "broadcast_receivers_expected", "broadcast_receivers_delivered",
    "report_latency_p95_ms", "emergency_delivered", "invalid_evidence_rejected",
    "invalid_certificates_rejected", "transport_rejections", "pending_events",
    "phy_tx_bytes", "mac_contention_ms_total", "codec_encode_operations",
    "codec_decode_operations", "codec_compression_cpu_ms",
    "codec_decompression_cpu_ms", "codec_total_cpu_ms",
    "recovery_nacks_sent", "recovery_nacks_received", "recovery_repair_packets",
    "recovery_fallback_packets", "recovery_completed_receivers",
    "recovery_recovered_receivers", "recovery_invalid_fragments",
    "recovery_invalid_controls", "recovery_acknowledged_receivers",
)


@dataclass(frozen=True)
class Condition:
    strategy: str
    transport: str

    @property
    def name(self) -> str:
        return f"{self.strategy}__{self.transport}"


def conditions(modes: tuple[str, ...] = MODES,
               include_service_baselines: bool = True) -> tuple[Condition, ...]:
    if not modes or any(m not in MODES for m in modes):
        raise ValueError("invalid mode list")
    unique = tuple(dict.fromkeys(modes))
    baseline = (Condition("direct", "raw"), Condition("aggregation", "raw")) \
        if include_service_baselines else ()
    return baseline + tuple(Condition(strategy, mode) for strategy in ("fixed", "adaptive")
                            for mode in unique)


def security_class(condition: Condition, cfg: Config) -> str:
    if condition.strategy in ("direct", "aggregation"):
        return "UNCERTIFIED_SERVICE_BASELINE"
    return f"SIGNED_FULL_EVIDENCE_QUORUM_f={cfg.fault_budget}"


def _check_fairness(sim: DynamicPlatoonSimulator, cfg: Config, result: dict):
    if sim.strategy not in ("fixed", "adaptive"):
        return
    if cfg.fault_budget is None:
        raise ValueError("Stage6 requires explicit common fault_budget")
    for entry in result["per_round"]:
        n = len(entry["committee"])
        if not n:
            continue
        state = sim.rounds[entry["round"]]
        if n < 3*cfg.fault_budget+1 and state.outcome == "insufficient_committee":
            continue  # explicit failure, never counted as valid certified result
        if n < 3*cfg.fault_budget+1 or entry["quorum"] != n-cfg.fault_budget:
            raise AssertionError("security-budget comparison cannot be certified")
        if state.certificate is not None and not sim._verify_certificate(
                state.report, state.certificate):
            raise AssertionError("invalid certificate produced")
    if result["pending_events"]:
        raise AssertionError("backlog truncation makes byte comparisons unsound")


def _row(result: dict, condition: Condition, cfg: Config,
         scenario_name: str, axis: str, axis_value: int | float | str) -> dict:
    d = {
        "scenario": scenario_name, "sweep_axis": axis, "sweep_value": axis_value,
        "condition": condition.name, "strategy": condition.strategy,
        "evidence_transport": condition.transport, "security_class": security_class(condition, cfg),
        "seed": cfg.seed, "vehicles": cfg.n_vehicles, "rounds": cfg.rounds,
        "fault_budget": cfg.fault_budget, "fixed_size": cfg.fixed_committee,
        "adaptive_min": cfg.committee_min, "adaptive_max": cfg.committee_max,
        "v2v_loss": cfg.v2v_loss, "v2i_loss": cfg.v2i_loss, "v2v_mbps": cfg.v2v_mbps,
        "v2i_mbps": cfg.v2i_mbps,
        "radio_model": cfg.radio_model, "loss_model": cfg.loss_model,
        "recovery_chunk_bytes": cfg.recovery_chunk_bytes,
        "recovery_nack_rounds": cfg.recovery_nack_rounds,
        "compression_us_per_kb": cfg.compression_us_per_kb,
        "decompression_us_per_kb": cfg.decompression_us_per_kb,
        "network_trace_sha256": result.get("network_trace_sha256"),
        "mobility_trace_sha256": result.get("mobility_trace_sha256"),
    }
    return {**d, **{metric: result.get(metric) for metric in METRICS}}


def _sweep_override(cfg: Config, axis: str, value: str | float | int) -> Config:
    if axis == "none":
        return cfg
    if axis not in SWEEP_AXES:
        raise ValueError(f"invalid sweep axis: {axis}")
    if axis in ("vehicles", "fault_budget", "committee_min"):
        # Reject fraction values instead of silently truncating them.
        x = float(value)
        if not x.is_integer():
            raise ValueError("integer parameter requires an integer")
        val = int(x)
    else:
        val = float(value)
    if axis == "vehicles":
        return replace(cfg, n_vehicles=val)
    if axis == "fault_budget":
        min_size = 3*val+1
        return replace(cfg, fault_budget=val,
                       committee_min=max(cfg.committee_min, min_size),
                       committee_max=max(cfg.committee_max, min_size),
                       fixed_committee=max(cfg.fixed_committee, min_size))
    if axis == "committee_min":
        return replace(cfg, committee_min=val,
                       committee_max=max(cfg.committee_max, val))
    return replace(cfg, **{axis: val})


def run_matrix(cfg: Config, seeds: tuple[int, ...],
               modes: tuple[str, ...] = MODES, *, scenario_name: str = "nominal",
               axis: str = "none", values: tuple[str, ...] = ("base",),
               include_service_baselines: bool = True,
               collect_packets: bool = False) -> tuple[list[dict], list[dict], list[dict]]:
    if cfg.fault_budget is None:
        raise ValueError("Stage6 comparisons must use explicit same fault budget")
    if not seeds or not values:
        raise ValueError("need nonempty seeds and parameter values")
    if len(set(seeds)) != len(seeds) or len(set(values)) != len(values):
        raise ValueError("duplicate seeds/axis values distort pairing")
    conds = conditions(modes, include_service_baselines)
    rows, runs, packets = [], [], []
    for v in values:
        base = _sweep_override(cfg, axis, v)
        for seed in seeds:
            condition_cfg = replace(base, seed=int(seed))
            for condition in conds:
                effective = replace(condition_cfg, evidence_transport=condition.transport)
                engine = DynamicPlatoonSimulator(effective, condition.strategy)
                result = engine.run()
                _check_fairness(engine, effective, result)
                row = _row(result, condition, effective, scenario_name, axis, v)
                rows.append(row)
                runs.append({"condition": condition.name,
                             "axis": axis, "axis_value": v,
                             "simulation": result})
                if collect_packets:
                    packets.extend({"scenario": scenario_name, "condition": condition.name,
                                    "seed": seed, "axis": axis, "axis_value": v,
                                    **packet} for packet in engine.network.packet_records())
    return rows, runs, packets


def paired_ablations(rows: list[dict]) -> list[dict]:
    """Within each strategy and seed, compare to unoptimized raw unicast.

    Observations include failures; avoiding success-only selection bias is key.
    The match is by scenario/axis/value/fault-budget/seed/strategy.
    """
    groups: dict[tuple, dict[str, dict]] = {}
    for row in rows:
        if row["strategy"] not in ("fixed", "adaptive"):
            continue
        key = (row["scenario"], row["sweep_axis"], str(row["sweep_value"]),
               row["fault_budget"], row["seed"], row["strategy"])
        groups.setdefault(key, {})[row["evidence_transport"]] = row
    pairs: dict[tuple, list[dict]] = {}
    for key, modes in groups.items():
        ref = modes.get("raw")
        if ref is None or ref["tx_bytes"] == 0:
            continue
        for mode, candidate in modes.items():
            if mode == "raw":
                continue
            info = {
                "total_saving_fraction": 1-candidate["tx_bytes"]/ref["tx_bytes"],
                "proposal_saving_fraction": (1-candidate["proposal_tx_bytes"]/
                                            ref["proposal_tx_bytes"])
                                            if ref["proposal_tx_bytes"] else math.nan,
                "report_delivery_delta": candidate["report_delivered_rounds"] -
                                         ref["report_delivered_rounds"],
                "source_coverage_delta": (
                    candidate["source_coverage_rate"] - ref["source_coverage_rate"])
                    if candidate["source_coverage_rate"] is not None
                    and ref["source_coverage_rate"] is not None else math.nan,
                "seed": key[4],
            }
            bucket = key[:4] + (key[5], mode)
            pairs.setdefault(bucket, []).append(info)
    out = []
    for key in sorted(pairs, key=str):
        items = pairs[key]
        savings = [x["total_saving_fraction"] for x in items]
        proposals = [x["proposal_saving_fraction"] for x in items
                     if math.isfinite(x["proposal_saving_fraction"])]
        coverage = [x["source_coverage_delta"] for x in items
                    if math.isfinite(x["source_coverage_delta"])]
        margin = (1.96*stdev(savings)/math.sqrt(len(savings))
                  if len(savings) > 1 else None)
        out.append({
            "scenario": key[0], "sweep_axis": key[1], "sweep_value": key[2],
            "fault_budget": key[3], "strategy": key[4], "candidate_mode": key[5],
            "baseline_mode": "raw", "matched_seeds": len(items),
            "mean_total_saving_fraction": round(mean(savings), 6),
            "ci95_normal_low": round(mean(savings)-margin, 6) if margin is not None else None,
            "ci95_normal_high": round(mean(savings)+margin, 6) if margin is not None else None,
            "mean_proposal_saving_fraction": round(mean(proposals), 6) if proposals else None,
            "mean_report_delivery_delta_rounds": round(mean(
                x["report_delivery_delta"] for x in items), 6),
            "mean_source_coverage_delta": round(mean(coverage),6) if coverage else None,
            "all_pairs_same_report_delivery": all(
                x["report_delivery_delta"] == 0 for x in items),
        })
    return out


def _write_csv(path: Path, rows: list[dict], *, columns: list[str] | None = None):
    if not rows:
        return
    keys = columns or list(rows[0])
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=keys)
        writer.writeheader()
        writer.writerows(rows)


def export_stage6(out_dir: str | Path, rows: list[dict], runs: list[dict],
                  packets: list[dict], *, experiment: str,
                  params: dict) -> list[str]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths = []
    summary_path = out / "stage6_summary.csv"
    _write_csv(summary_path, rows)
    paths.append(str(summary_path))
    ablation_rows = paired_ablations(rows)
    ablation_path = out / "stage6_paired_ablation.csv"
    _write_csv(ablation_path, ablation_rows)
    if ablation_rows:
        paths.append(str(ablation_path))
    runs_path = out / "stage6_raw_runs.json"
    runs_path.write_text(json.dumps({
        "version": __version__, "status": "APPLICATION_LEVEL_DISCRETE_EVENT_ONLY",
        "experiment": experiment, "parameters": params, "runs": runs,
        "security_warning": "No equivalence with uncertified Direct/Aggregation. "
                            "Quorum f budget matches fixed/adaptive only. "
                            "Broadcast changes liveness and radio service assumptions.",
    }, ensure_ascii=False, indent=2, allow_nan=False), encoding="utf-8")
    paths.append(str(runs_path))
    if packets:
        packet_path = out / "stage6_packet_attempts.csv"
        _write_csv(packet_path, packets)
        paths.append(str(packet_path))
    manifest = {
        "version": __version__, "experiment": experiment,
        "conditions": sorted({row["condition"] for row in rows}),
        "seed_count": len({row["seed"] for row in rows}), "run_count": len(rows),
        "parameters": params,
        "outputs_sha256": {
            Path(p).name: hashlib.sha256(Path(p).read_bytes()).hexdigest()
            for p in paths
        },
        "caveats": [
            "Ed25519 seeded fixture is not a deployment security implementation",
            "application-level TX payload bytes, not 802.11p / NR-V2X PHY airtime",
            "lossless decoding and full signature verification for all consensus modes",
            "broadcast is a one-hop idealized shared PHY transmission with no ARQ",
            "fixed/adaptive have equal declared f but different committee sizes",
            "direct/aggregation have no quorum certificate and are service-only baselines",
            "95% normal intervals are descriptive, not an empirical safety guarantee",
        ],
    }
    manifest_path = out / "stage6_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    paths.append(str(manifest_path))
    return paths
