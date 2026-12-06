"""Protocol data types. All cryptographic bindings refer to payload() methods."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any
from .quorum_policy import quorum_size
from .codec import digest

EMERGENCY_EVENTS = frozenset({"emergency_brake", "collision_warning", "obstacle"})

@dataclass(frozen=True)
class VehicleMessage:
    vehicle_id: str
    platoon_id: str
    epoch: int
    round_id: int
    timestamp_ms: int
    x_m: float
    speed_mps: float
    acceleration_mps2: float
    event_type: str
    nonce: str

    def payload(self) -> dict[str, Any]:
        return vars(self).copy()

@dataclass(frozen=True)
class SignedMessage:
    message: VehicleMessage
    signature: str

    def to_wire(self) -> dict[str, Any]:
        return {"message": self.message.payload(), "signature": self.signature}

    def id(self) -> str:
        return digest(self.to_wire(), "signed-vehicle-message")

@dataclass(frozen=True)
class Report:
    platoon_id: str
    epoch: int
    round_id: int
    expected_members: tuple[str, ...]
    reporting_members: tuple[str, ...]
    missing_members: tuple[str, ...]
    avg_speed_mps: float
    min_speed_mps: float
    max_speed_mps: float
    center_x_m: float
    event_records: tuple[dict[str, str], ...]
    merkle_root: str

    def payload(self) -> dict[str, Any]:
        return {
            "platoon_id": self.platoon_id, "epoch": self.epoch,
            "round_id": self.round_id,
            "expected_members": list(self.expected_members),
            "reporting_members": list(self.reporting_members),
            "missing_members": list(self.missing_members),
            "avg_speed_mps": self.avg_speed_mps,
            "min_speed_mps": self.min_speed_mps,
            "max_speed_mps": self.max_speed_mps,
            "center_x_m": self.center_x_m,
            "event_records": list(self.event_records),
            "merkle_root": self.merkle_root
        }

    def id(self) -> str:
        return digest(self.payload(), "platoon-report")

@dataclass(frozen=True)
class CommitteeConfig:
    platoon_id: str
    epoch: int
    round_id: int
    members: tuple[str, ...]
    f: int
    leader_id: str
    primary_id: str
    backup_id: str

    def __post_init__(self) -> None:
        if not isinstance(self.platoon_id, str) or not self.platoon_id.strip():
            raise ValueError("platoon_id must be non-empty")
        if not isinstance(self.epoch, int) or self.epoch < 0:
            raise ValueError("epoch must be a non-negative integer")
        if not isinstance(self.round_id, int) or self.round_id < 0:
            raise ValueError("round_id must be a non-negative integer")
        if not isinstance(self.members, tuple) or len(self.members) < 4:
            raise ValueError("Committee must contain at least four members")
        if any(not isinstance(member, str) or not member.strip()
               for member in self.members):
            raise ValueError("Committee member IDs must be non-empty strings")
        if len(set(self.members)) != len(self.members):
            raise ValueError("Committee member IDs must be unique")
        if not isinstance(self.f, int) or isinstance(self.f, bool) or self.f < 0:
            raise ValueError("f must be a non-negative integer")
        quorum_size(len(self.members), self.f)
        if self.leader_id not in self.members:
            raise ValueError("Leader must be a committee member")
        if self.primary_id == self.backup_id:
            raise ValueError("Primary and backup must differ")
        if self.primary_id not in self.members or self.backup_id not in self.members:
            raise ValueError("Deputies must be committee members")

    @property
    def quorum(self) -> int:
        # Intersection of two size c-f quorums includes at least f+1 members.
        return quorum_size(len(self.members), self.f)

    def payload(self) -> dict[str, Any]:
        return {
            "platoon_id": self.platoon_id, "epoch": self.epoch,
            "round_id": self.round_id, "members": list(self.members), "f": self.f,
            "leader_id": self.leader_id, "primary_id": self.primary_id,
            "backup_id": self.backup_id
        }

    def id(self) -> str:
        return digest(self.payload(), "committee-config")

@dataclass(frozen=True)
class Candidate:
    report: Report
    config_id: str
    evidence: tuple[SignedMessage, ...]

    def to_wire(self) -> dict[str, Any]:
        return {
            "report": self.report.payload(), "config_id": self.config_id,
            "evidence": [m.to_wire() for m in self.evidence]
        }

@dataclass(frozen=True)
class Vote:
    voter_id: str
    config_id: str
    report_id: str
    platoon_id: str
    epoch: int
    round_id: int
    decision: str
    signature: str

    def payload(self) -> dict[str, Any]:
        return {k: v for k, v in vars(self).items() if k != "signature"}

    def to_wire(self) -> dict[str, Any]:
        return {**self.payload(), "signature": self.signature}

@dataclass(frozen=True)
class QuorumCertificate:
    config_id: str
    report_id: str
    votes: tuple[Vote, ...]

    def to_wire(self) -> dict[str, Any]:
        return {"config_id": self.config_id, "report_id": self.report_id,
                "votes": [v.to_wire() for v in self.votes]}

    def id(self) -> str:
        return digest(self.to_wire(), "quorum-certificate")

@dataclass(frozen=True)
class BackupState:
    """Leader-signed full report and certificate explicitly delivered to backup."""
    report: Report
    config_id: str
    certificate: QuorumCertificate
    sender_id: str
    backup_id: str
    signature: str

    def payload(self) -> dict[str, Any]:
        return {
            "report_id": self.report.id(),
            "config_id": self.config_id,
            "certificate_id": self.certificate.id(),
            "sender_id": self.sender_id,
            "backup_id": self.backup_id,
        }

    def to_wire(self) -> dict[str, Any]:
        return {
            "report": self.report.payload(),
            "config_id": self.config_id,
            "certificate": self.certificate.to_wire(),
            "sender_id": self.sender_id,
            "backup_id": self.backup_id,
            "signature": self.signature,
        }


@dataclass(frozen=True)
class ForwardPacket:
    report: Report
    config_id: str
    certificate: QuorumCertificate | None
    forwarder_id: str
    role: str
    signature: str

    def payload(self) -> dict[str, Any]:
        return {"report_id": self.report.id(), "config_id": self.config_id,
                "certificate_id": self.certificate.id() if self.certificate else None,
                "forwarder_id": self.forwarder_id, "role": self.role}

    def to_wire(self) -> dict[str, Any]:
        return {"report": self.report.payload(), "config_id": self.config_id,
                "certificate": self.certificate.to_wire() if self.certificate else None,
                "forwarder_id": self.forwarder_id, "role": self.role,
                "signature": self.signature}

@dataclass(frozen=True)
class Ack:
    accepted: bool
    reason: str
    report_id: str

    def to_wire(self) -> dict[str, Any]:
        return vars(self).copy()
