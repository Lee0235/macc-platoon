"""Stage 7 bounded, authenticated selective-NACK recovery for broadcast evidence.

Every receiver reconstructs the *entire* compressed proposal, verifies its
SHA-256 transport checksum and hands it to the normal decompression and
full-signature validation path. Hashes alone never authorize voting.

This is a protocol-level one-hop model, not 802.11p block ACK or a production
Byzantine reliable broadcast implementation.
"""
from __future__ import annotations

import hashlib
import math
import struct
from dataclasses import dataclass, field
from typing import Any, Callable

MAGIC = b"MACC7FR"
HEADER = struct.Struct("!7sHH32s")
MAX_FRAGMENTS = 65535


def fragment(wire: bytes, size: int) -> list[bytes]:
    if not isinstance(wire, bytes) or not wire or not 64 <= size <= 65535:
        raise ValueError("invalid proposal/fragment size")
    count = math.ceil(len(wire) / size)
    if not 1 <= count <= MAX_FRAGMENTS:
        raise ValueError("too many evidence fragments")
    checksum = hashlib.sha256(wire).digest()
    return [HEADER.pack(MAGIC, index, count, checksum) + wire[index*size:(index+1)*size]
            for index in range(count)]


def parse_fragment(raw: bytes) -> tuple[int, int, bytes, bytes]:
    if not isinstance(raw, bytes) or len(raw) <= HEADER.size:
        raise ValueError("missing/short fragment")
    magic, index, count, checksum = HEADER.unpack(raw[:HEADER.size])
    if magic != MAGIC or not 0 < count <= MAX_FRAGMENTS or index >= count:
        raise ValueError("invalid fragment header")
    return index, count, checksum, raw[HEADER.size:]


@dataclass
class Reception:
    chunks: dict[int, bytes] = field(default_factory=dict)
    counted: int = 0
    delivered: bool = False
    nack_sent: int = 0
    last_nack_at: float = -1.0


class EvidenceRecovery:
    """Single proposal and round, with per-recipient reception state."""

    def __init__(self, *, network: Any, events: Any, identities: Any,
                 cfg: Any, round_index: int, collector: str,
                 destinations: list[str], wire: bytes,
                 on_complete: Callable[[str, bytes], None],
                 enable_fallback: bool = False):
        self.network, self.events, self.identities, self.cfg = (
            network, events, identities, cfg)
        self.round_index, self.collector = round_index, collector
        self.destinations = tuple(sorted(set(destinations)))
        if collector in self.destinations:
            raise ValueError("broadcast sender cannot be receiver")
        self.wire = wire
        self.pieces = fragment(wire, cfg.recovery_chunk_bytes)
        self.digest = hashlib.sha256(wire).hexdigest()
        self.on_complete = on_complete
        self.enable_fallback = enable_fallback
        self.receivers = {uid: Reception() for uid in self.destinations}
        self.acknowledged: set[str] = set()
        self._accepted_nack_round: dict[str, int] = {}
        self.nacks_sent = 0
        self.nacks_received = 0
        self.repair_packets = 0
        self.fallback_packets = 0
        self.fallback_acks = 0
        self.invalid_fragments = 0
        self.invalid_controls = 0
        self.recovered_receivers = 0
        self.broadcast_complete_time_ms: float | None = None

    def start(self):
        if not self.destinations:
            return
        for index, packet in enumerate(self.pieces):
            self.network.send_broadcast(
                self.collector, list(self.destinations), "proposal_chunk",
                self.round_index, packet,
                lambda uid, ok, p=packet: self._broadcast_result(uid, ok, p))

    def _broadcast_result(self, uid: str, ok: bool, raw: bytes):
        if ok:
            self._accept(uid, raw)
        state = self.receivers[uid]
        state.counted += 1
        if state.counted == len(self.pieces):
            self.broadcast_complete_time_ms = self.events.now_ms
            self.events.after(self.cfg.recovery_nack_delay_ms, self._check_missing, uid)
            if self.enable_fallback:
                self.events.after(self.cfg.recovery_fallback_ms, self._fallback, uid)

    def _accept(self, uid: str, raw: bytes):
        state = self.receivers[uid]
        if state.delivered:
            return
        try:
            index, count, checksum, payload = parse_fragment(raw)
            if (count != len(self.pieces) or checksum.hex() != self.digest
                    or len(payload) > self.cfg.recovery_chunk_bytes):
                raise ValueError("wrong proposal/length")
            if index in state.chunks and state.chunks[index] != payload:
                raise ValueError("conflicting evidence chunk")
            state.chunks[index] = payload
            if len(state.chunks) == len(self.pieces):
                joined = b"".join(state.chunks[i] for i in range(len(self.pieces)))
                if hashlib.sha256(joined).hexdigest() != self.digest:
                    state.chunks.clear()
                    raise ValueError("proposal transport checksum failed")
                state.delivered = True
                if state.nack_sent:
                    self.recovered_receivers += 1
                self.on_complete(uid, joined)
                receipt = self.identities.sign(uid, {
                    "type": "proposal_recovery_ack", "round": self.round_index,
                    "collector": self.collector, "receiver": uid, "digest": self.digest,
                })
                self.network.send(uid, self.collector, "proposal_recovery_ack",
                                  self.round_index, receipt,
                                  lambda ok, who=uid, pkt=receipt: self._ack(ok, who, pkt),
                                  retries=0)
        except (ValueError, IndexError, KeyError):
            self.invalid_fragments += 1

    def _control_valid(self, uid: str, packet: dict, expected_type: str) -> bool:
        body = packet.get("body", {}) if isinstance(packet, dict) else {}
        return bool(
            isinstance(body, dict) and self.identities.verify(uid, packet)
            and body.get("type") == expected_type
            and body.get("round") == self.round_index
            and body.get("receiver") == uid
            and body.get("collector") == self.collector
            and body.get("digest") == self.digest
        )

    def _ack(self, ok: bool, uid: str, pkt: dict):
        if not ok:
            return
        if not self._control_valid(uid, pkt, "proposal_recovery_ack"):
            self.invalid_controls += 1
            return
        self.acknowledged.add(uid)

    def _check_missing(self, uid: str):
        state = self.receivers[uid]
        if state.delivered or state.nack_sent >= self.cfg.recovery_nack_rounds:
            return
        missing = sorted(set(range(len(self.pieces))) - state.chunks.keys())
        if not missing:
            return
        state.nack_sent += 1
        state.last_nack_at = self.events.now_ms
        request = self.identities.sign(uid, {
            "type": "proposal_nack", "round": self.round_index,
            "collector": self.collector, "receiver": uid, "digest": self.digest,
            "missing": missing, "request": state.nack_sent,
        })
        self.nacks_sent += 1
        self.network.send(uid, self.collector, "proposal_nack", self.round_index,
                          request, lambda ok, u=uid, p=request: self._nack_arrival(ok, u, p),
                          retries=0)
        # A lost NACK or lost repair must not cause indefinite retries.
        self.events.after(self.cfg.recovery_retry_ms, self._check_missing, uid)

    def _nack_arrival(self, ok: bool, uid: str, pkt: dict):
        if not ok:
            return
        if not self._control_valid(uid, pkt, "proposal_nack"):
            self.invalid_controls += 1
            return
        body = pkt["body"]
        missing = body.get("missing")
        request_no = body.get("request")
        if (type(request_no) is not int or not 1 <= request_no <= self.cfg.recovery_nack_rounds
                or request_no <= self._accepted_nack_round.get(uid, 0)
                or request_no > self.receivers[uid].nack_sent
                or not isinstance(missing, list)
                or len(missing) == 0 or len(missing) > len(self.pieces)
                or len(missing) != len(set(missing))
                or any(type(x) is not int or x < 0 or x >= len(self.pieces)
                       for x in missing)):
            self.invalid_controls += 1
            return
        self._accepted_nack_round[uid] = request_no
        self.nacks_received += 1
        if self.receivers[uid].delivered:
            return
        for index in missing:
            self.repair_packets += 1
            raw = self.pieces[index]
            self.network.send(
                self.collector, uid, "proposal_repair", self.round_index, raw,
                lambda delivered, who=uid, p=raw: self._accept(who, p) if delivered else None,
                retries=0)

    def _fallback(self, uid: str):
        if uid in self.acknowledged:
            return
        self.fallback_packets += 1
        self.network.send(self.collector, uid, "proposal_fallback", self.round_index,
                          self.wire, lambda ok, who=uid: self._fallback_arrival(who, ok),
                          retries=self.cfg.retry_limit)

    def _fallback_arrival(self, uid: str, ok: bool):
        if not ok:
            return
        if not self.receivers[uid].delivered:
            self.receivers[uid].delivered = True
            self.on_complete(uid, self.wire)
        self.fallback_acks += 1
        self.acknowledged.add(uid)

    def summary(self) -> dict:
        return {
            "recovery_nacks_sent": self.nacks_sent,
            "recovery_nacks_received": self.nacks_received,
            "recovery_repair_packets": self.repair_packets,
            "recovery_fallback_packets": self.fallback_packets,
            "recovery_completed_receivers": sum(x.delivered for x in self.receivers.values()),
            "recovery_recovered_receivers": self.recovered_receivers,
            "recovery_invalid_fragments": self.invalid_fragments,
            "recovery_invalid_controls": self.invalid_controls,
            "recovery_acknowledged_receivers": len(self.acknowledged),
        }
