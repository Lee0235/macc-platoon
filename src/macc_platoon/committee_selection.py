"""Deterministic, static committee selection for Consensus v1.

This module deliberately uses pre-provisioned static profiles. It is not the
mobility-aware/adaptive selection algorithm planned for the next stage.
"""
from __future__ import annotations

import hashlib
import math
import random
from dataclasses import dataclass
from typing import Iterable, Mapping

from .models import CommitteeConfig


@dataclass(frozen=True)
class MemberProfile:
    """Synthetic, pre-provisioned capability/reliability profile in [0, 1]."""
    vehicle_id: str
    reliability: float
    availability: float
    link_quality: float
    compute_capacity: float
    residual_energy: float

    def __post_init__(self) -> None:
        if not isinstance(self.vehicle_id, str) or not self.vehicle_id.strip():
            raise ValueError("vehicle_id must be a non-empty string")
        for name in ("reliability", "availability", "link_quality",
                     "compute_capacity", "residual_energy"):
            value = getattr(self, name)
            if (not isinstance(value, (int, float))
                    or not math.isfinite(value) or not 0.0 <= value <= 1.0):
                raise ValueError(f"{name} must be finite and in [0, 1]")

    @property
    def selection_score(self) -> float:
        """Static score; weights are fixed for reproducibility in Consensus v1."""
        return (
            0.30 * self.reliability
            + 0.25 * self.availability
            + 0.20 * self.link_quality
            + 0.15 * self.compute_capacity
            + 0.10 * self.residual_energy
        )

    @property
    def deputy_score(self) -> float:
        return (
            0.45 * self.reliability
            + 0.35 * self.availability
            + 0.20 * self.link_quality
        )

    def to_wire(self) -> dict[str, float | str]:
        return {
            "vehicle_id": self.vehicle_id,
            "reliability": self.reliability,
            "availability": self.availability,
            "link_quality": self.link_quality,
            "compute_capacity": self.compute_capacity,
            "residual_energy": self.residual_energy,
            "selection_score": round(self.selection_score, 8),
            "deputy_score": round(self.deputy_score, 8),
        }


@dataclass(frozen=True)
class CommitteeSelection:
    config: CommitteeConfig
    ranked_members: tuple[str, ...]
    profile_scores: tuple[tuple[str, float], ...]
    policy: str = "static_weighted_profile_v1"

    def to_wire(self) -> dict:
        return {
            "policy": self.policy,
            "config": self.config.payload(),
            "config_id": self.config.id(),
            "ranked_members": list(self.ranked_members),
            "profile_scores": [
                {"vehicle_id": member, "score": round(score, 8)}
                for member, score in self.profile_scores
            ],
            "primary_id": self.config.primary_id,
            "backup_id": self.config.backup_id,
            "leader_id": self.config.leader_id,
            "adaptive": self.policy.startswith("adaptive_"),
        }


def generate_static_profiles(roster: Iterable[str], seed: int) -> dict[str, MemberProfile]:
    """Generate reproducible synthetic profiles; never represents measured mobility."""
    members = tuple(roster)
    if not members or len(set(members)) != len(members):
        raise ValueError("Roster must be non-empty and contain unique IDs")
    rng = random.Random(seed)
    return {
        member: MemberProfile(
            vehicle_id=member,
            reliability=round(rng.uniform(0.65, 1.0), 8),
            availability=round(rng.uniform(0.65, 1.0), 8),
            link_quality=round(rng.uniform(0.60, 1.0), 8),
            compute_capacity=round(rng.uniform(0.50, 1.0), 8),
            residual_energy=round(rng.uniform(0.40, 1.0), 8),
        )
        for member in members
    }


def select_committee(
    roster: Iterable[str],
    profiles: Mapping[str, MemberProfile],
    committee_size: int,
    *,
    seed: int,
    platoon_id: str,
    epoch: int,
    round_id: int,
    f: int | None = None,
) -> CommitteeSelection:
    """Select a fixed committee and deputies using a reproducible static score.

    Selection is performed before the protocol round and its control-message
    overhead is not charged by the v0.2.0 simulator. Dynamic reconfiguration
    and mobility-aware scoring are explicitly out of scope for this stage.
    """
    members = tuple(roster)
    if not platoon_id or not isinstance(platoon_id, str):
        raise ValueError("platoon_id must be non-empty")
    if not isinstance(epoch, int) or epoch < 0:
        raise ValueError("epoch must be a non-negative integer")
    if not isinstance(round_id, int) or round_id < 0:
        raise ValueError("round_id must be a non-negative integer")
    if not members or len(set(members)) != len(members):
        raise ValueError("Roster must be non-empty and contain unique IDs")
    if any(not isinstance(member, str) or not member.strip() for member in members):
        raise ValueError("Roster IDs must be non-empty strings")
    if not isinstance(committee_size, int) or not 4 <= committee_size <= len(members):
        raise ValueError("committee_size must be between 4 and roster size")
    if set(profiles) != set(members):
        raise ValueError("Profiles must cover exactly the roster")
    for member, profile in profiles.items():
        if not isinstance(profile, MemberProfile) or profile.vehicle_id != member:
            raise ValueError(f"Profile key/identity mismatch for {member!r}")

    max_f = (committee_size - 1) // 3
    f = max_f if f is None else f
    if not isinstance(f, int) or f < 0 or committee_size < 3 * f + 1:
        raise ValueError("Committee size must satisfy c >= 3f+1")

    def tie_key(member: str) -> str:
        raw = f"{seed}|{platoon_id}|{epoch}|{round_id}|{member}".encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    ranked_all = tuple(sorted(
        members,
        key=lambda member: (
            -profiles[member].selection_score,
            tie_key(member),
            member,
        ),
    ))
    ranked_selected = ranked_all[:committee_size]
    committee_members = tuple(sorted(ranked_selected))
    deputy_ranked = sorted(
        ranked_selected,
        key=lambda member: (
            -profiles[member].deputy_score,
            tie_key(member),
            member,
        ),
    )
    primary_id, backup_id = deputy_ranked[:2]
    config = CommitteeConfig(
        platoon_id=platoon_id,
        epoch=epoch,
        round_id=round_id,
        members=committee_members,
        f=f,
        leader_id=primary_id,
        primary_id=primary_id,
        backup_id=backup_id,
    )
    scores = tuple((member, profiles[member].selection_score)
                   for member in ranked_all)
    return CommitteeSelection(
        config=config,
        ranked_members=ranked_all,
        profile_scores=scores,
    )
