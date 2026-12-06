"""Authenticated platoon report aggregation with deterministic commitments."""
from __future__ import annotations

import hashlib
from math import ceil
from typing import Iterable
from .codec import finite
from .crypto import PublicDirectory
from .models import Report, SignedMessage

class AggregationError(ValueError):
    pass

def merkle_root(messages: Iterable[SignedMessage]) -> str:
    """Merkle commitment to ordered signed messages (not membership proof)."""
    ordered = sorted(messages, key=lambda x: x.message.vehicle_id)
    leaves = [
        hashlib.sha256(b"\x00" + bytes.fromhex(signed.id())).digest()
        for signed in ordered
    ]
    if not leaves:
        return hashlib.sha256(b"\x02empty").hexdigest()
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [hashlib.sha256(b"\x01" + leaves[i] + leaves[i+1]).digest()
                  for i in range(0, len(leaves), 2)]
    return leaves[0].hex()

def validate_message(signed: SignedMessage, directory: PublicDirectory,
                     platoon_id: str, epoch: int, round_id: int,
                     roster: Iterable[str]) -> bool:
    msg = signed.message
    if (msg.vehicle_id not in roster or msg.platoon_id != platoon_id
            or msg.epoch != epoch or msg.round_id != round_id
            or msg.timestamp_ms < 0 or not msg.nonce
            or not finite(msg.x_m, msg.speed_mps, msg.acceleration_mps2)
            or msg.speed_mps < 0 or not isinstance(msg.event_type, str)
            or not msg.event_type):
        return False
    return directory.verify(msg.vehicle_id, "VEHICLE", msg.payload(), signed.signature)

def build_report(messages: Iterable[SignedMessage], directory: PublicDirectory,
                 roster: Iterable[str], platoon_id: str, epoch: int,
                 round_id: int, min_coverage: float = .7) -> Report:
    if not 0 < min_coverage <= 1:
        raise ValueError("min_coverage must be in (0,1]")
    members = tuple(sorted(roster))
    if not members or len(members) != len(set(members)):
        raise AggregationError("Empty/duplicate platoon roster")
    seen: dict[str, SignedMessage] = {}
    for signed in messages:
        vid = signed.message.vehicle_id
        if vid in seen:
            raise AggregationError("Duplicate report from vehicle " + vid)
        if not validate_message(signed, directory, platoon_id, epoch, round_id, members):
            raise AggregationError("Invalid authenticated report: " + vid)
        seen[vid] = signed
    if len(seen) < ceil(len(members) * min_coverage):
        raise AggregationError("Insufficient member coverage")
    ordered = [seen[k] for k in sorted(seen)]
    values = [m.message for m in ordered]
    events = tuple({"vehicle_id": m.vehicle_id, "event_type": m.event_type}
                   for m in values if m.event_type != "normal")
    return Report(
        platoon_id=platoon_id, epoch=epoch, round_id=round_id,
        expected_members=members, reporting_members=tuple(sorted(seen)),
        missing_members=tuple(k for k in members if k not in seen),
        avg_speed_mps=round(sum(v.speed_mps for v in values)/len(values), 5),
        min_speed_mps=round(min(v.speed_mps for v in values), 5),
        max_speed_mps=round(max(v.speed_mps for v in values), 5),
        center_x_m=round(sum(v.x_m for v in values)/len(values), 5),
        event_records=events, merkle_root=merkle_root(ordered)
    )
