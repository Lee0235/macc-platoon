"""Stage 5 event-scheduled shared-radio model.

All transmissions have unique packet IDs; retransmissions share the packet's
ID but have distinct attempt indices. Application bytes count completed
attempts; pending requests are reported separately at bounded cutoff.
"""
from __future__ import annotations

import hashlib
from collections import defaultdict
from dataclasses import dataclass, asdict
from typing import Any, Callable

from .core import Config, EventQueue, Vehicle, canonical
from .trace_model import NetworkTrace


@dataclass
class Transmission:
    time_ms: float
    finished_ms: float
    src: str
    dst: str
    tag: str
    round_index: int
    channel: str
    attempt: int
    bytes: int
    airtime_ms: float
    queue_ms: float
    success: bool
    reason: str
    packet_id: str = ""
    phy_bytes: int = 0
    mac_contention_ms: float = 0.0


class Network:
    def __init__(self, events: EventQueue, cfg: Config,
                 vehicles: dict[str, Vehicle]):
        self.events, self.cfg, self.vehicles = events, cfg, vehicles
        self.busy_until = {"V2V": 0.0, "V2I": 0.0}
        self.ledger: list[Transmission] = []
        self.blocked: set[tuple[int, str, str]] = set()
        self._sequence: dict[tuple[int, str, str, str], int] = defaultdict(int)
        self.outstanding: dict[str, dict[str, Any]] = {}
        self._uniform_log: list[tuple[str, int, float]] = []
        self.trace = NetworkTrace(cfg.network_trace_path) if cfg.radio_model == "trace" else None
        self.ge_bad: dict[tuple[str, str], bool] = {}
        self.phy_total_bytes = 0
        self.broadcasts_sent = 0
        self.broadcast_receivers_expected = 0
        self.broadcast_receivers_delivered = 0
        self.broadcast_receiver_drops: dict[str, int] = {}

    def _exists_and_active(self, uid: str) -> bool:
        return uid == "RSU" or (uid in self.vehicles and self.vehicles[uid].active)

    def _distance(self, src: str, dst: str) -> float:
        def position(uid: str) -> float:
            return self.cfg.rsu_x_m if uid == "RSU" else self.vehicles[uid].position(
                self.events.now_ms)
        return abs(position(src) - position(dst))

    @property
    def _nonce(self) -> dict[tuple[int, str, str, str, int], int]:
        """Packets already sent per (round, src, dst, tag, attempt).

        v0.5.0 counted these explicitly; v0.4.1 keys the random stream on
        ``packet_id`` instead, which is equivalent but collision-free. Exposed
        as a read-only view so Stage 6 call sites and tests stay meaningful.
        """
        return {(r, src, dst, tag, 0): n
                for (r, src, dst, tag), n in self._sequence.items()}

    def _uniform(self, r: int, src: str, dst: str, tag: str,
                 attempt: int, packet_id: str = "") -> float:
        # Each unique logical transmission uses a distinct counter-based stream.
        # Correlation between retries can only be modelled explicitly later.
        key = f"{self.cfg.seed}|{r}|{src}|{dst}|{tag}|{packet_id}|{attempt}".encode()
        return int.from_bytes(hashlib.sha256(key).digest()[:8], "big") / 2**64

    def _link(self, src: str, dst: str, now_ms: float, channel: str):
        if self.trace:
            trace = self.trace.at(src, dst, now_ms)
            return trace.rate_mbps, trace.loss_probability, trace.propagation_ms
        rate = self.cfg.v2i_mbps if channel == "V2I" else self.cfg.v2v_mbps
        p = self.cfg.v2i_loss if channel == "V2I" else self.cfg.v2v_loss
        return rate, p, self.cfg.propagation_ms

    def _airtime(self, size: int, rate: float, identity: str):
        if self.cfg.radio_model == "simple":
            return (self.cfg.radio_overhead_ms + size * 8.0 / (rate * 1000),
                    size, 0.0)
        mac = self.cfg.mac_header_bytes
        nonce = int.from_bytes(hashlib.sha256(
            f"{self.cfg.seed}|MAC|{identity}".encode()).digest()[:4], "big")
        slot_count = nonce % (self.cfg.cw_min + 1)
        contention = (self.cfg.difs_us + slot_count * self.cfg.slot_us) / 1000
        preamble = self.cfg.phy_preamble_us / 1000
        return (self.cfg.radio_overhead_ms + preamble + contention
                + (size + mac) * 8.0 / (rate * 1000), size + mac, contention)

    def _lost(self, p: float, src: str, dst: str, r: int, tag: str,
              attempt: int, packet_id: str) -> bool:
        if self.cfg.loss_model == "gilbert_elliott":
            link = (src, dst)
            bad = self.ge_bad.get(link, False)
            change = self._uniform(r, src, dst, tag, attempt, packet_id + ":ge")
            if bad and change < self.cfg.ge_bad_to_good:
                bad = False
            elif not bad and change < self.cfg.ge_good_to_bad:
                bad = True
            self.ge_bad[link] = bad
            correlated = self.cfg.ge_loss_bad if bad else self.cfg.ge_loss_good
            p = 1-(1-p)*(1-correlated)
        rand = self._uniform(r, src, dst, tag, attempt, packet_id)
        self._uniform_log.append((packet_id, attempt, rand))
        return rand < min(0.999, p)

    def send(self, src: str, dst: str, tag: str, r: int, payload: Any,
             callback: Callable[[bool], None], retries: int | None = None):
        size = len(payload) if isinstance(payload, bytes) else len(canonical(payload))
        if size < 1:
            raise ValueError("empty packet")
        allowed = self.cfg.retry_limit if retries is None else retries
        if allowed < 0:
            raise ValueError("negative retries")
        key = (r, src, dst, tag)
        number = self._sequence[key]
        self._sequence[key] += 1
        packet_id = f"{r}:{src}:{dst}:{tag}:{number}"
        channel = "V2I" if "RSU" in (src, dst) else "V2V"
        self.outstanding[packet_id] = {
            "bytes": size, "channel": channel, "created_ms": self.events.now_ms,
        }

        def attempt(k: int):
            now = self.events.now_ms
            rate, _, propagation = self._link(src, dst, now, channel)
            air, phy_bytes, contention = self._airtime(
                size, rate, f"{packet_id}:{k}")
            start = max(now, self.busy_until[channel])
            self.busy_until[channel] = start + air
            end = start + air + propagation
            queue_delay = start - now

            def finish():
                distance = self._distance(src, dst) if (
                    (src in self.vehicles or src == "RSU") and
                    (dst in self.vehicles or dst == "RSU")
                ) else float("inf")
                max_range = self.cfg.v2i_range_m if channel == "V2I" else self.cfg.v2v_range_m
                if not self._exists_and_active(src) or not self._exists_and_active(dst):
                    reason = "offline"
                elif (r, src, tag) in self.blocked:
                    reason = "injected_failure"
                elif distance > max_range:
                    reason = "out_of_range"
                else:
                    _, baseline, _ = self._link(src, dst, start, channel)
                    p = baseline if self.trace else min(0.999, baseline + .10 * (distance / max_range)**4)
                    reason = "radio_loss" if self._lost(
                        p, src, dst, r, tag, k, packet_id) else "ok"
                success = reason == "ok"
                self.ledger.append(Transmission(
                    start, end, src, dst, tag, r, channel, k + 1, size,
                    air, queue_delay, success, reason, packet_id,
                    phy_bytes, contention))
                self.phy_total_bytes += phy_bytes
                if success or k >= allowed:
                    self.outstanding.pop(packet_id, None)
                    callback(success)
                else:
                    self.events.after(self.cfg.retry_backoff_ms * (k + 1), attempt, k + 1)
            self.events.at(end, finish)
        attempt(0)

    def send_broadcast(self, src: str, destinations: list[str], tag: str, r: int,
                       payload: Any, callback: Callable[[str, bool], None]):
        """One shared V2V transmission, independent per-listener reception.

        Simplified idealized one-hop broadcast. No group ARQ/ACK, no collisions,
        no cooperative reception and no unmodeled retransmissions. The ledger
        has ONE airtime/byte record; per-recipient losses have separate metrics.
        """
        dsts = sorted(set(destinations))
        if not dsts:
            return
        if src == "RSU" or "RSU" in dsts or src in dsts:
            raise ValueError("broadcast must use V2V peers excluding sender")
        size = len(payload) if isinstance(payload, bytes) else len(canonical(payload))
        if size < 1:
            raise ValueError("empty broadcast")
        self.broadcasts_sent += 1
        self.broadcast_receivers_expected += len(dsts)
        now = self.events.now_ms
        key = (r, src, "BCAST", tag)
        number = self._sequence[key]
        self._sequence[key] += 1
        packet_id = f"{r}:{src}:BCAST:{tag}:{number}"
        rate, _, propagation = self._link(src, "BCAST", now, "V2V")
        air, phy_bytes, contention = self._airtime(size, rate, packet_id)
        start = max(now, self.busy_until["V2V"])
        self.busy_until["V2V"] = start + air
        end = start + air + propagation
        queue_ms = start - now
        self.outstanding[packet_id] = {
            "bytes": size, "channel": "V2V", "created_ms": now,
        }

        def finish():
            outcomes: list[tuple[str, bool, str]] = []
            for dst in dsts:
                if not self._exists_and_active(src) or not self._exists_and_active(dst):
                    reason = "offline"
                elif (r, src, tag) in self.blocked:
                    reason = "injected_failure"
                elif self._distance(src, dst) > self.cfg.v2v_range_m:
                    reason = "out_of_range"
                else:
                    d = self._distance(src, dst)
                    _, base, _ = self._link(src, dst, start, "V2V")
                    p = base if self.trace else min(0.999, base + .10 * (d / self.cfg.v2v_range_m)**4)
                    reason = "radio_loss" if self._lost(
                        p, src, dst, r, tag, 0, packet_id + ":" + dst) else "ok"
                outcomes.append((dst, reason == "ok", reason))
            any_ok = any(ok for _, ok, _ in outcomes)
            self.ledger.append(Transmission(
                start, end, src, "BCAST", tag, r, "V2V", 1, size,
                air, queue_ms, any_ok, "ok" if any_ok else "broadcast_all_failed",
                packet_id, phy_bytes, contention))
            self.phy_total_bytes += phy_bytes
            self.outstanding.pop(packet_id, None)
            for dst, ok, reason in outcomes:
                if ok:
                    self.broadcast_receivers_delivered += 1
                else:
                    self.broadcast_receiver_drops[reason] = (
                        self.broadcast_receiver_drops.get(reason, 0) + 1)
                # Link-specific receive propagation is relevant only in trace
                # mode. For the common simple/CSMA model retain legacy timing.
                if self.trace:
                    _, _, rx_propagation = self._link(src, dst, start, "V2V")
                    self.events.at(max(self.events.now_ms,
                                       start + air + rx_propagation), callback, dst, ok)
                else:
                    callback(dst, ok)
        self.events.at(end, finish)

    def summary(self) -> dict:
        items = self.ledger
        v2v = [p for p in items if p.channel == "V2V"]
        v2i = [p for p in items if p.channel == "V2I"]
        pending_v2v = sum(v["bytes"] for v in self.outstanding.values()
                          if v["channel"] == "V2V")
        pending_v2i = sum(v["bytes"] for v in self.outstanding.values()
                          if v["channel"] == "V2I")
        return {
            "tx_packets": len(items),
            "radio_model": self.cfg.radio_model,
            "loss_model": self.cfg.loss_model,
            "network_trace_sha256": self.trace.sha256 if self.trace else None,
            "phy_tx_bytes": self.phy_total_bytes,
            "mac_contention_ms_total": round(sum(x.mac_contention_ms for x in items), 5),
            "tx_bytes": sum(p.bytes for p in items),
            "v2v_tx_bytes": sum(p.bytes for p in v2v),
            "v2i_tx_bytes": sum(p.bytes for p in v2i),
            "v2v_airtime_ms": round(sum(p.airtime_ms for p in v2v), 5),
            "v2i_airtime_ms": round(sum(p.airtime_ms for p in v2i), 5),
            "queue_delay_ms_total": round(sum(p.queue_ms for p in items), 5),
            "attempts_failed": sum(not p.success for p in items),
            "retransmissions": sum(p.attempt > 1 for p in items),
            "broadcasts_sent": self.broadcasts_sent,
            "broadcast_receivers_expected": self.broadcast_receivers_expected,
            "broadcast_receivers_delivered": self.broadcast_receivers_delivered,
            "broadcast_receiver_drops": dict(sorted(self.broadcast_receiver_drops.items())),
            "proposal_tx_bytes": sum(p.bytes for p in items if p.tag.startswith("proposal")),
            "proposal_tx_packets": sum(p.tag.startswith("proposal") for p in items),
            "drop_reasons": {reason: sum(p.reason == reason for p in items)
                             for reason in sorted({p.reason for p in items}) if reason != "ok"},
            "pending_packets": len(self.outstanding),
            "pending_bytes": pending_v2v + pending_v2i,
            "pending_v2v_bytes": pending_v2v,
            "pending_v2i_bytes": pending_v2i,
            "total_generated_packets": sum(self._sequence.values()),
        }

    def packet_records(self) -> list[dict]:
        return [asdict(p) for p in self.ledger]
