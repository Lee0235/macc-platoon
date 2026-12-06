"""Observe real zlib CPU wall time on the current host; never call it radio time."""
from __future__ import annotations

import hashlib
import platform
import statistics
import time
import zlib
from .core import canonical, digest
from .protocol import DynamicPlatoonSimulator
from dataclasses import replace


def calibrate(cfg, iterations: int = 60):
    if not 5 <= iterations <= 10000:
        raise ValueError("iterations must be 5..10000")
    sim = DynamicPlatoonSimulator(replace(cfg, evidence_transport="raw", rounds=1), "fixed")
    sim.run()
    state = sim.rounds[0]
    payload = canonical({"report": state.report,
                         "evidence": sorted(state.evidence.values(),
                                            key=lambda x: x["body"]["vehicle"]),
                         "config_hash": digest(state.signed_config["body"])})
    compressed = zlib.compress(payload, level=6)
    # Warm up but keep only timed isolated codec loops.
    for _ in range(5):
        assert zlib.decompress(zlib.compress(payload, level=6)) == payload
    encode_ns, decode_ns = [], []
    for _ in range(iterations):
        start = time.perf_counter_ns()
        output = zlib.compress(payload, level=6)
        encode_ns.append(time.perf_counter_ns() - start)
        start = time.perf_counter_ns()
        assert zlib.decompress(output) == payload
        decode_ns.append(time.perf_counter_ns() - start)
    def detail(samples, input_bytes):
        return {"median_ms": round(statistics.median(samples)/1e6, 6),
                "mean_ms": round(statistics.mean(samples)/1e6, 6),
                "median_us_per_input_kb": round(
                    statistics.median(samples)/1e3 / (input_bytes/1024), 5)}
    return {"version": "0.6.0", "type": "HOST_MEASURED_CODEC_ONLY",
            "python": platform.python_version(), "machine": platform.machine(),
            "iterations": iterations, "bytes_uncompressed": len(payload),
            "bytes_compressed": len(compressed),
            "sha256_source": hashlib.sha256(payload).hexdigest(),
            "compress": detail(encode_ns, len(payload)),
            "decompress": detail(decode_ns, len(compressed)),
            "caveat": "Single-host median codec timing; no signature/JSON/OS scheduling costs, "
                      "no mobile ECU energy measurement. Recalibrate on target hardware."}
