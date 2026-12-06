"""Replayable synthetic mobility observations and time-varying link predictions.

Observations represent *previous beacon* estimates available before a reporting
round. They are not sourced from the unsigned future report or simulator oracle.
This is a simple research model, not SUMO, ns-3, 802.11p or NR sidelink.
"""
from __future__ import annotations
import math
import random
from dataclasses import dataclass
from statistics import median
from typing import Mapping

from .committee_selection import MemberProfile

def clamp(value: float, lo: float = 0.02, hi: float = 0.999) -> float:
    return max(lo, min(hi, value))


@dataclass(frozen=True)
class MobilityObservation:
    vehicle_id: str
    position_m: float
    speed_mps: float
    link_quality: float
    observed_at_ms: float = 0.0

    def __post_init__(self) -> None:
        if not self.vehicle_id:
            raise ValueError("vehicle_id cannot be empty")
        for name in ("position_m", "speed_mps", "link_quality", "observed_at_ms"):
            value = getattr(self, name)
            if not isinstance(value, (int, float)) or not math.isfinite(value):
                raise ValueError(f"{name} must be finite")
        if self.speed_mps < 0 or not 0 <= self.link_quality <= 1:
            raise ValueError("Invalid observation: negative speed or link quality outside [0,1]")
        if self.observed_at_ms < 0:
            raise ValueError("Observation time cannot be negative")

    def to_wire(self) -> dict:
        return vars(self).copy()


def synthetic_observations(
    roster: tuple[str, ...],
    profiles: Mapping[str, MemberProfile],
    *,
    seed: int,
    speed_dispersion_mps: float = 1.2,
    vehicle_spacing_m: float = 10.0,
) -> dict[str, MobilityObservation]:
    """Create the same prior-beacon snapshot for all compared strategies."""
    if not math.isfinite(speed_dispersion_mps) or speed_dispersion_mps < 0:
        raise ValueError("speed dispersion must be nonnegative and finite")
    if not math.isfinite(vehicle_spacing_m) or vehicle_spacing_m <= 0:
        raise ValueError("spacing must be finite and positive")
    if set(profiles) != set(roster):
        raise ValueError("Observation profiles must cover the roster")
    rng = random.Random(seed)
    return {
        vid: MobilityObservation(
            vehicle_id=vid,
            position_m=round(i * vehicle_spacing_m + rng.uniform(-0.8, 0.8), 6),
            speed_mps=round(max(0.0, 24.0 + rng.gauss(0.0, speed_dispersion_mps)), 6),
            link_quality=profiles[vid].link_quality,
        )
        for i, vid in enumerate(roster)
    }


@dataclass
class MobilityLinkModel:
    """Crude independent link-success estimate with motion extrapolation."""
    observations: dict[str, MobilityObservation]
    v2v_range_m: float = 250.0
    rsu_range_m: float = 350.0
    rsu_x_m: float = 0.0
    prediction_horizon_s: float = 1.0

    def __post_init__(self) -> None:
        if not self.observations:
            raise ValueError("A mobility link model needs observations")
        if (self.v2v_range_m <= 0 or self.rsu_range_m <= 0
                or self.prediction_horizon_s <= 0
                or not all(math.isfinite(x) for x in (
                    self.v2v_range_m, self.rsu_range_m,
                    self.rsu_x_m, self.prediction_horizon_s
                ))):
            raise ValueError("Invalid link model parameters")

    def _position(self, member: str, t_ms: float) -> float:
        obs = self.observations[member]
        return obs.position_m + obs.speed_mps * ((t_ms - obs.observed_at_ms) / 1000.0)

    def success_probability(self, sender: str, receiver: str,
                            medium: str, at_ms: float = 0.0) -> float:
        if not math.isfinite(at_ms) or at_ms < 0:
            raise ValueError("at_ms must be finite and nonnegative")
        if medium == "V2V":
            if sender not in self.observations or receiver not in self.observations:
                return 0.02
            a = self.observations[sender]
            b = self.observations[receiver]
            distance = abs(self._position(sender, at_ms) - self._position(receiver, at_ms))
            relative_speed = abs(a.speed_mps - b.speed_mps)
            quality = math.sqrt(a.link_quality * b.link_quality)
            distance_factor = max(0.0, 1.0 - 0.85 * (distance / self.v2v_range_m)**2)
            stability = math.exp(-relative_speed * self.prediction_horizon_s /
                                 self.v2v_range_m)
            return clamp(quality * distance_factor * stability)
        if medium == "V2I":
            member = receiver if sender == "RSU" else sender
            if member not in self.observations:
                return 0.02
            a = self.observations[member]
            distance = abs(self._position(member, at_ms) - self.rsu_x_m)
            distance_factor = max(0.0, 1.0 - 0.8 * (distance / self.rsu_range_m)**2)
            return clamp(a.link_quality * distance_factor)
        raise ValueError("Unsupported medium")

    def platoon_center(self) -> tuple[float, float]:
        return (float(median(x.position_m for x in self.observations.values())),
                float(median(x.speed_mps for x in self.observations.values())))

    def node_features(self, vehicle_id: str) -> dict[str, float]:
        a = self.observations[vehicle_id]
        center_x, center_speed = self.platoon_center()
        gap = abs(a.position_m - center_x)
        relative_speed = abs(a.speed_mps - center_speed)
        slack = max(0.0, self.v2v_range_m - gap)
        # Conservative lifetime proxy, capped to a finite horizon.
        lifetime_s = 100.0 if relative_speed < 0.01 else min(100.0, slack / relative_speed)
        stability = clamp(lifetime_s / 20.0, 0.0, 1.0)
        members = tuple(k for k in self.observations if k != vehicle_id)
        if members:
            local_delivery = sum(
                self.success_probability(vehicle_id, v, "V2V")
                for v in members
            ) / len(members)
        else:
            local_delivery = 0.0
        return {
            "platoon_stability": stability,
            "predicted_v2v_success": local_delivery,
            "predicted_v2i_success": self.success_probability(vehicle_id, "RSU", "V2I"),
            "predicted_link_lifetime_s": lifetime_s,
        }
