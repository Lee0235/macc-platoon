"""Stage 7 fair-seed reliability/CPU/radio experiments and artifact export."""
from __future__ import annotations

import csv
import hashlib
import json
from dataclasses import replace
from pathlib import Path
from statistics import mean, stdev

from .core import Config
from .stage6_experiments import paired_ablations, run_matrix, _sweep_override, SWEEP_AXES

STAGE7_MODES = ("raw", "unicast_zlib", "broadcast_zlib",
                "broadcast_zlib_nack", "broadcast_zlib_fallback")
STAGE7_AXES = SWEEP_AXES + (
    "recovery_chunk_bytes", "recovery_nack_rounds", "recovery_fallback_ms",
    "compression_us_per_kb", "decompression_us_per_kb",
    "ge_good_to_bad", "ge_bad_to_good", "ge_loss_bad", "loss_model",
    "radio_model",
)


def override(cfg: Config, axis: str, raw: str) -> Config:
    if axis in SWEEP_AXES:
        return _sweep_override(cfg, axis, raw)
    if axis not in STAGE7_AXES:
        raise ValueError(f"unsupported Stage7 sweep axis {axis}")
    if axis in ("radio_model", "loss_model"):
        value = raw
    elif axis in ("recovery_chunk_bytes", "recovery_nack_rounds"):
        numeric = float(raw)
        if not numeric.is_integer():
            raise ValueError("integer-valued sweep parameter required")
        value = int(numeric)
    else:
        value = float(raw)
    return replace(cfg, **{axis: value})


def run_stage7_matrix(cfg: Config, *, seeds: tuple[int, ...],
                      modes: tuple[str, ...] = STAGE7_MODES,
                      axis: str = "none", values: tuple[str, ...] = ("base",),
                      scenario_name: str = "loss", packets: bool = False,
                      baselines: bool = True):
    if not seeds or not values or len(set(values)) != len(values):
        raise ValueError("invalid seeds / axis values")
    rows, runs, traces = [], [], []
    for value in values:
        condition_cfg = cfg if axis == "none" else override(cfg, axis, value)
        rr, run, packet_rows = run_matrix(
            condition_cfg, tuple(seeds), tuple(modes), scenario_name=scenario_name,
            include_service_baselines=baselines, collect_packets=packets)
        for row in rr:
            row["sweep_axis"], row["sweep_value"] = axis, value
        for result in run:
            result["axis"], result["axis_value"] = axis, value
        for result in packet_rows:
            result["axis"], result["axis_value"] = axis, value
        rows.extend(rr)
        runs.extend(run)
        traces.extend(packet_rows)
    return rows, runs, traces


def _csv(out: Path, rows: list[dict]):
    if rows:
        with out.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
    else:
        out.write_text("", encoding="utf-8")


def stage7_means(rows: list[dict]) -> list[dict]:
    buckets = {}
    for row in rows:
        key = (row["scenario"], row["sweep_axis"], str(row["sweep_value"]),
               row["strategy"], row["evidence_transport"], row["fault_budget"])
        buckets.setdefault(key, []).append(row)
    out = []
    for key, data in sorted(buckets.items(), key=lambda x: str(x[0])):
        summarized = {
            "scenario": key[0], "axis": key[1], "value": key[2],
            "strategy": key[3], "mode": key[4], "fault_budget": key[5],
            "seeds": len(data), "max_possible_delivered_rounds": data[0]["rounds"],
        }
        for metric in ("tx_bytes", "phy_tx_bytes", "proposal_tx_bytes",
                       "report_delivered_rounds", "report_latency_p95_ms",
                       "codec_total_cpu_ms", "recovery_nacks_sent",
                       "recovery_repair_packets", "recovery_fallback_packets"):
            values = [float(x[metric]) for x in data if x[metric] is not None]
            summarized["mean_" + metric] = round(mean(values), 5) if values else None
            summarized["sd_" + metric] = round(stdev(values), 5) if len(values)>1 else None
        out.append(summarized)
    return out


def export_stage7(folder: str | Path, *, cfg: Config, rows: list[dict],
                  runs: list[dict], packets: list[dict], parameters: dict):
    out = Path(folder)
    out.mkdir(parents=True, exist_ok=True)
    files = {}
    for name, data in (("stage7_summary.csv", rows),
                       ("stage7_means.csv", stage7_means(rows)),
                       ("stage7_paired_ablation.csv", paired_ablations(rows))):
        path = out / name
        _csv(path, data)
        files[name] = str(path)
    if packets:
        name = "stage7_packet_attempts.csv"
        path = out / name
        _csv(path, packets)
        files[name] = str(path)
    run_path = out / "stage7_raw_runs.json"
    run_path.write_text(json.dumps({
        "version": "0.6.0", "data_class": "SIMULATED_DISCRETE_EVENT",
        "parameters": parameters, "runs": runs,
        "note": "Transport verifies full signed evidence, but this simulator is not an "
                "asynchronous BFT protocol nor an ns-3 execution.",
    }, indent=2, ensure_ascii=False, allow_nan=False), encoding="utf-8")
    files[run_path.name] = str(run_path)
    manifest = {
        "version": "0.6.0", "run_count": len(rows),
        "test_conditions": sorted({r["condition"] for r in rows}),
        "seeds": sorted({r["seed"] for r in rows}),
        "parameters": parameters,
        "model_classification": ("EXTERNAL_LINK_PROFILE_REPLAY" if cfg.radio_model == "trace"
                                 else "CSMA_APPROXIMATION" if cfg.radio_model == "csma_approx"
                                 else "APPLICATION_LEVEL_SIMPLE_RADIO"),
        "input_sha256": {
            field: hashlib.sha256(Path(path).read_bytes()).hexdigest()
            for field, path in (("network_trace", cfg.network_trace_path),
                                ("mobility_trace", cfg.mobility_trace_path)) if path
        },
        "output_sha256": {name: hashlib.sha256(Path(path).read_bytes()).hexdigest()
                          for name, path in files.items()},
        "limitations": [
            "No ns-3 / SUMO binaries were executed by the trace adapter",
            "Trace CSV holds link profile estimates, NOT packet outcome replay",
            "Global V2V carrier-sensing model does not simulate hidden terminals, OFDM, or SINR",
            "CPU coefficient is an illustrative/calibrated assumption; benchmark separately",
            "Security of Direct/Aggregation not equivalent to signed full-evidence quorum",
            "Matched seeds do not mean identical packet-level drop traces",
            "NACK/ACK authentication uses research demo keys",
            "95% descriptive intervals do not establish liveness guarantees",
        ],
    }
    manifest_path = out / "stage7_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    files[manifest_path.name] = str(manifest_path)
    return files
