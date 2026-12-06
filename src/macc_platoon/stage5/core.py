"""Deterministic event simulation, authenticated messages and scenario schema.

Simulation keys are derived from seed for REPRODUCIBILITY ONLY.
Never use these keys for any production security or anonymity claim.
"""
from __future__ import annotations

import hashlib
import heapq
import math
from dataclasses import asdict, dataclass, field
from typing import Any, Callable


from macc_platoon.codec import canonical as canonical
from macc_platoon.crypto import DemoKeyStore, PublicDirectory


def digest(data: Any) -> str:
    return hashlib.sha256(canonical(data)).hexdigest()


class IdentityRegistry:
    """Stage 4 shared DemoKeyStore and PublicDirectory, domain separated.

    Keys are deterministic test-only fixtures, never deployable credentials.
    """

    def __init__(self, seed: int, vehicle_ids: list[str]):
        self._keys = DemoKeyStore(seed)
        self.public = PublicDirectory()
        for uid in sorted(set(vehicle_ids + ["RSU"])):
            self._keys.enroll(uid, self.public)

    def sign(self, uid: str, body: dict) -> dict:
        if not isinstance(body, dict):
            raise ValueError("signable body must be dict")
        return {"body": body,
                "signature": self._keys.sign(uid, "STAGE5", body)}

    def verify(self, uid: str, wrapped: dict) -> bool:
        if not isinstance(wrapped, dict) or not isinstance(uid, str):
            return False
        body = wrapped.get("body")
        return isinstance(body, dict) and self.public.verify(
            uid, "STAGE5", body, wrapped.get("signature"))



class EventQueue:
    def __init__(self):
        self.now_ms = 0.0
        self._heap: list[tuple[float, int, Callable, tuple]] = []
        self._sequence = 0
        self.events_executed = 0

    @property
    def pending_events(self) -> int:
        return len(self._heap)

    def at(self, when_ms: float, callback: Callable, *args: Any):
        if when_ms < self.now_ms - 1e-9:
            raise ValueError("cannot schedule an event in the past")
        if not math.isfinite(when_ms):
            raise ValueError("nonfinite event time")
        self._sequence += 1
        heapq.heappush(self._heap, (float(when_ms), self._sequence, callback, args))

    def after(self, delay_ms: float, callback: Callable, *args: Any):
        if delay_ms < 0:
            raise ValueError("negative delay")
        self.at(self.now_ms + delay_ms, callback, *args)

    def run(self, until_ms: float):
        if not math.isfinite(until_ms) or until_ms < self.now_ms:
            raise ValueError("invalid time horizon")
        while self._heap and self._heap[0][0] <= until_ms:
            when, _, fn, args = heapq.heappop(self._heap)
            self.now_ms = when
            self.events_executed += 1
            fn(*args)
        self.now_ms = max(self.now_ms, until_ms)

    def drain(self, maximum_time_ms: float | None = None,
              max_events: int = 2_000_000) -> bool:
        """Process events until idle (True) or explicit resource limit (False).

        ``maximum_time_ms`` defaults to a long finite horizon so Stage 6 call
        sites keep v0.5.0 ergonomics without weakening the v0.4.1 bounded-drain
        guarantee: the bound still applies, it is just taken from the default.
        """
        if maximum_time_ms is None:
            maximum_time_ms = self.now_ms + 1_000_000.0
        if maximum_time_ms < self.now_ms or max_events < 1:
            raise ValueError("invalid drain bound")
        initial = self.events_executed
        while self._heap and self.events_executed-initial < max_events:
            time, _, callback, args = self._heap[0]
            if time > maximum_time_ms:
                break
            heapq.heappop(self._heap)
            self.now_ms = time
            self.events_executed += 1
            callback(*args)
        return not self._heap


@dataclass(frozen=True)
class MobilityChange:
    time_ms: float
    vehicle_id: str
    action: str  # join / leave / speed
    speed_mps: float | None = None

    def __post_init__(self):
        if self.time_ms < 0 or self.action not in ("join", "leave", "speed"):
            raise ValueError("invalid mobility change")
        if self.action == "speed" and self.speed_mps is None:
            raise ValueError("speed update must specify speed_mps")


@dataclass
class Vehicle:
    vehicle_id: str
    reference_x_m: float
    reference_time_ms: float
    speed_mps: float
    active: bool = True

    def position(self, now_ms: float) -> float:
        return self.reference_x_m + self.speed_mps * (now_ms - self.reference_time_ms) / 1000

    def update_speed(self, now_ms: float, new_speed_mps: float):
        self.reference_x_m = self.position(now_ms)
        self.reference_time_ms = now_ms
        self.speed_mps = new_speed_mps


@dataclass(frozen=True)
class Config:
    seed: int = 42
    n_vehicles: int = 20
    rounds: int = 3
    round_period_ms: float = 700.0
    collection_window_ms: float = 80.0
    consensus_deadline_ms: float = 420.0
    ack_timeout_ms: float = 70.0
    v2v_mbps: float = 12.0
    v2i_mbps: float = 12.0
    v2v_loss: float = 0.0
    v2i_loss: float = 0.0
    v2v_range_m: float = 300.0
    v2i_range_m: float = 650.0
    rsu_x_m: float = 200.0
    initial_spacing_m: float = 5.0
    initial_speed_mps: float = 22.0
    retry_limit: int = 2
    retry_backoff_ms: float = 5.0
    radio_overhead_ms: float = 0.3
    propagation_ms: float = 0.5
    fixed_committee: int = 7
    # Stage 6 common fault budget; v0.4.1 named this fault_tolerance_f.
    fault_budget: int = 1
    # "drain": account for all scheduled network attempts until idle or max drain.
    # "deadline": report incomplete requests explicitly at observation cutoff.
    simulation_end_mode: str = "drain"
    max_extra_drain_ms: float = 1_000_000.0
    committee_min: int = 4
    committee_max: int = 7
    coverage_min: float = 0.65
    # Stage 6: how the collector's proposal reaches the other committee members.
    # "raw" reproduces v0.4.1; compression/broadcast never replace signature
    # verification, they only change the number of radio bytes on the wire.
    evidence_transport: str = "raw"
    # Stage 7 recovery: bounded NACK rounds and optional authenticated ACK-based fallback.
    recovery_chunk_bytes: int = 900
    recovery_nack_rounds: int = 2
    recovery_nack_delay_ms: float = 8.0
    recovery_retry_ms: float = 28.0
    recovery_fallback_ms: float = 85.0
    # CPU service-time coefficients in microseconds per codec *input* KB:
    # compression input=raw proposal, decompression input=compressed wire.
    # Defaults retain v0.5.0 behavior; calibrate on target hardware separately.
    compression_us_per_kb: float = 0.0
    decompression_us_per_kb: float = 0.0
    codec_fixed_us: float = 0.0
    # Optional approximate 802.11p-like carrier sensing, NOT a full PHY/MAC.
    radio_model: str = "simple"  # simple / csma_approx / trace
    mac_header_bytes: int = 40
    phy_preamble_us: float = 40.0
    difs_us: float = 58.0
    slot_us: float = 13.0
    cw_min: int = 15
    loss_model: str = "iid"  # iid / gilbert_elliott
    ge_good_to_bad: float = 0.04
    ge_bad_to_good: float = 0.25
    ge_loss_good: float = 0.01
    ge_loss_bad: float = 0.6
    network_trace_path: str = ""
    mobility_trace_path: str = ""
    # E.g. MobilityChange(700, "V002", "leave")
    mobility_changes: tuple[MobilityChange, ...] = ()
    # Format: (round_index, vehicle_id)
    emergencies: tuple[tuple[int, str], ...] = ()
    # Simulated primary V2I failure AFTER valid certificate / report construction
    fail_primary_rounds: tuple[int, ...] = ()
    # Simulated backup synchronization outage, permits no uninformed failover
    fail_backup_sync_rounds: tuple[int, ...] = ()
    # Signed but internally contradictory proposals / byzantine voters
    tamper_proposal_rounds: tuple[int, ...] = ()
    malicious_ids: tuple[str, ...] = ()
    # Signed vote for a different digest (detectable by recipients)
    equivocate_rounds: tuple[int, ...] = ()
    # Inject a duplicate after a successfully delivered emergency packet
    replay_emergency_rounds: tuple[int, ...] = ()

    @property
    def fault_tolerance_f(self) -> int:
        """v0.4.1 name, kept as a read-only alias for older call sites."""
        return self.fault_budget

    def __post_init__(self):
        if not 1 <= self.n_vehicles <= 10000 or not 1 <= self.rounds <= 10000:
            raise ValueError("invalid number of vehicles or rounds")
        for v in (self.round_period_ms, self.collection_window_ms,
                  self.consensus_deadline_ms, self.ack_timeout_ms,
                  self.v2v_mbps, self.v2i_mbps, self.v2v_range_m, self.v2i_range_m):
            if v <= 0 or not math.isfinite(v):
                raise ValueError("time, rate and range must be positive and finite")
        if self.collection_window_ms >= self.consensus_deadline_ms:
            raise ValueError("collection window must precede consensus deadline")
        if self.consensus_deadline_ms >= self.round_period_ms:
            raise ValueError("consensus deadline must fall within one round")
        if not 0 <= self.v2v_loss < 1 or not 0 <= self.v2i_loss < 1:
            raise ValueError("invalid packet loss")
        if not 0 < self.coverage_min <= 1:
            raise ValueError("invalid coverage threshold")
        if not 1 <= self.committee_min <= self.committee_max:
            raise ValueError("invalid committee sizes")
        if self.fixed_committee < 4 or self.retry_limit < 0:
            raise ValueError("invalid fixed committee or retry limit")
        if (not isinstance(self.fault_budget, int)
                or isinstance(self.fault_budget, bool)
                or self.fault_budget < 0):
            raise ValueError("invalid Byzantine fault budget")
        if self.simulation_end_mode not in ("drain", "deadline"):
            raise ValueError("simulation_end_mode must be drain or deadline")
        if self.recovery_chunk_bytes < 64 or self.recovery_chunk_bytes > 65535:
            raise ValueError("recovery_chunk_bytes must be in [64,65535]")
        if not 0 <= self.recovery_nack_rounds <= 20:
            raise ValueError("invalid NACK retry budget")
        for v in (self.recovery_nack_delay_ms, self.recovery_retry_ms,
                  self.recovery_fallback_ms, self.compression_us_per_kb,
                  self.decompression_us_per_kb, self.codec_fixed_us,
                  self.phy_preamble_us, self.difs_us, self.slot_us):
            if not math.isfinite(v) or v < 0:
                raise ValueError("invalid recovery/CPU/MAC parameters")
        if self.radio_model not in ("simple", "csma_approx", "trace"):
            raise ValueError("unsupported radio model")
        if self.loss_model not in ("iid", "gilbert_elliott"):
            raise ValueError("unsupported loss model")
        if self.mac_header_bytes < 0 or self.cw_min < 0:
            raise ValueError("invalid MAC overhead")
        for p in (self.ge_good_to_bad, self.ge_bad_to_good,
                  self.ge_loss_good, self.ge_loss_bad):
            if not 0 <= p <= 1:
                raise ValueError("invalid Gilbert-Elliott probability")
        if self.radio_model == "trace" and not self.network_trace_path:
            raise ValueError("trace radio model needs network_trace_path")
        from .evidence_transport import MODES
        if self.evidence_transport not in MODES:
            raise ValueError("unsupported evidence transport")
        if not math.isfinite(self.max_extra_drain_ms) or self.max_extra_drain_ms <= 0:
            raise ValueError("invalid max_extra_drain_ms")
        if (self.fixed_committee < 3*self.fault_budget+1 or
                self.committee_min < 3*self.fault_budget+1):
            raise ValueError("all committee sizes must satisfy c >= 3f+1")
        for r, uid in self.emergencies:
            if not 0 <= r < self.rounds or not uid.startswith("V"):
                raise ValueError("invalid emergency event")

    def public(self) -> dict:
        return asdict(self)


def merkle_root(messages: list[dict]) -> str:
    """Merkle commitment over ordered signed evidence (no inclusion proofs yet)."""
    nodes = [bytes.fromhex(digest(msg)) for msg in messages]
    if not nodes:
        return hashlib.sha256(b"").hexdigest()
    while len(nodes) > 1:
        if len(nodes) % 2:
            nodes.append(nodes[-1])
        nodes = [
            hashlib.sha256(nodes[i] + nodes[i + 1]).digest()
            for i in range(0, len(nodes), 2)
        ]
    return nodes[0].hex()


def percentile(values: list[float], quantile: float) -> float | None:
    if not values:
        return None
    vals = sorted(values)
    k = (len(vals) - 1) * quantile
    lower, higher = math.floor(k), math.ceil(k)
    return round(vals[lower] + (vals[higher] - vals[lower]) * (k - lower), 4)
