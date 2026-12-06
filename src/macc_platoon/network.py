"""Minimal reproducible event-driven network with per-link shared airtime.

It uses application-layer JSON bytes and a very coarse shared V2V / V2I
serialization server. It does not emulate PHY, MAC, backoff, SINR or fragmentation.
"""
from __future__ import annotations
import heapq
import random
from dataclasses import dataclass, field
from typing import Callable, Any
import math
from .codec import wire_size

class EventLoop:
    def __init__(self):
        self.now_ms: float = 0.0
        self._queue: list[tuple[float, int, Callable[[], None]]] = []
        self._serial = 0

    def call_later(self, delay_ms: float, callback: Callable[[], None]) -> None:
        if delay_ms < 0:
            raise ValueError("Negative time offset")
        self._serial += 1
        heapq.heappush(self._queue, (self.now_ms + delay_ms, self._serial, callback))

    def run(self, until_ms: float = 10000) -> None:
        if until_ms < self.now_ms:
            raise ValueError("Deadline in the past")
        while self._queue:
            t, _, callback = heapq.heappop(self._queue)
            if t > until_ms:
                self.now_ms = until_ms
                break
            self.now_ms = t
            callback()

@dataclass(frozen=True)
class Channel:
    bitrate_mbps: float
    propagation_ms: float
    drop_prob: float = 0.0

    def __post_init__(self):
        if not (self.bitrate_mbps > 0 and self.propagation_ms >= 0
                and 0 <= self.drop_prob <= 1):
            raise ValueError("Invalid channel parameters")

@dataclass
class PacketLog:
    at_ms: float
    arrival_ms: float
    sender: str
    receiver: str
    kind: str
    channel: str
    bytes: int
    airtime_ms: float
    queue_ms: float
    lost: bool
    link_success_probability: float = 1.0
    effective_delivery_probability: float = 1.0

    def to_wire(self) -> dict[str, Any]:
        return vars(self).copy()

class Network:
    def __init__(
        self, loop: EventLoop, seed: int, v2v: Channel, v2i: Channel,
        *, link_predictor: Callable[[str, str, str, float], float] | None = None,
        link_weight: float = 0.0,
    ):
        if not isinstance(link_weight, (int, float)) or not (
            math.isfinite(link_weight) and 0.0 <= link_weight <= 1.0
        ):
            raise ValueError("link_weight must be finite and in [0,1]")
        self.loop = loop
        self.rng = random.Random(seed)
        self.channels = {"V2V": v2v, "V2I": v2i}
        self.busy_until = {"V2V": 0.0, "V2I": 0.0}
        self.link_predictor = link_predictor
        self.link_weight = link_weight
        self.log: list[PacketLog] = []

    def send(self, *, sender: str, receiver: str, kind: str,
             medium: str, payload: object,
             on_receive: Callable[[], None]) -> None:
        ch = self.channels[medium]
        sent_at = self.loop.now_ms
        nbytes = wire_size(payload)
        # 1 megabit/s = 1000 bits/ms
        airtime_ms = nbytes*8 / (ch.bitrate_mbps*1000.0)
        start = max(sent_at, self.busy_until[medium])
        self.busy_until[medium] = start + airtime_ms
        arrival = start + airtime_ms + ch.propagation_ms
        predicted = 1.0
        if self.link_predictor is not None and self.link_weight > 0.0:
            predicted = float(self.link_predictor(sender, receiver, medium, start))
            if not math.isfinite(predicted) or not 0 <= predicted <= 1:
                raise ValueError("Link predictor must return a probability in [0,1]")
        effective_success = (
            (1.0 - ch.drop_prob) *
            ((1.0 - self.link_weight) + self.link_weight * predicted)
        )
        lost = self.rng.random() >= effective_success
        self.log.append(PacketLog(sent_at, arrival, sender, receiver,
                                  kind, medium, nbytes, airtime_ms,
                                  start - sent_at, lost, predicted, effective_success))
        if not lost:
            self.loop.call_later(arrival - sent_at, on_receive)

    def summary(self) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for medium in ("V2V", "V2I"):
            rows = [m for m in self.log if m.channel == medium]
            result[medium.lower() + "_bytes"] = sum(m.bytes for m in rows)
            result[medium.lower() + "_airtime_ms"] = round(
                sum(m.airtime_ms for m in rows), 5)
            result[medium.lower() + "_packets"] = len(rows)
        result["total_bytes"] = result["v2v_bytes"] + result["v2i_bytes"]
        result["sent_packets"] = len(self.log)
        result["lost_packets"] = sum(int(m.lost) for m in self.log)
        result["v2i_uplink_bytes"] = sum(
            m.bytes for m in self.log if m.channel == "V2I" and m.sender != "RSU")
        result["v2i_downlink_bytes"] = sum(
            m.bytes for m in self.log if m.channel == "V2I" and m.sender == "RSU")
        result["message_type_bytes"] = {
            kind: sum(m.bytes for m in self.log if m.kind == kind)
            for kind in sorted({m.kind for m in self.log})
        }
        return result
