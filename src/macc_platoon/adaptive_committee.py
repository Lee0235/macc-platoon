"""Mobility-aware *per-round* committee selection for the stage-4 MVP.

Fault bound f and committee size are held fixed across methods to preserve a
like-for-like quorum safety assumption. Selection changes members / deputies
from prior-beacon observations. There is no concurrent epoch migration here.
"""
from __future__ import annotations
import hashlib
from dataclasses import dataclass

from .committee_selection import CommitteeSelection, MemberProfile
from .mobility import MobilityLinkModel
from .models import CommitteeConfig


@dataclass(frozen=True)
class AdaptiveDecision:
    selection: CommitteeSelection
    features: tuple[dict, ...]
    observation_source: str = "synthetic_previous_beacon"

    def to_wire(self) -> dict:
        return {
            **self.selection.to_wire(),
            "observation_source": self.observation_source,
            "features": list(self.features),
            "dynamic_reconfiguration": False,
            "committee_size_adaptation": False,
        }


def select_adaptive_committee(
    roster: tuple[str, ...],
    profiles: dict[str, MemberProfile],
    link_model: MobilityLinkModel,
    committee_size: int,
    *,
    seed: int,
    platoon_id: str,
    epoch: int,
    round_id: int,
    f: int | None = None,
) -> AdaptiveDecision:
    if not 4 <= committee_size <= len(roster):
        raise ValueError("Invalid committee size")
    if len(roster) != len(set(roster)):
        raise ValueError("Roster contains duplicate identities")
    if set(profiles) != set(roster) or set(link_model.observations) != set(roster):
        raise ValueError("Profiles and observations must cover the same roster")
    f = ((committee_size - 1) // 3) if f is None else f
    if f < 0 or committee_size < 3 * f + 1:
        raise ValueError("Committee must satisfy c >= 3f+1")

    def tie(vid: str) -> str:
        return hashlib.sha256(
            f"{seed}|{platoon_id}|{epoch}|{round_id}|{vid}".encode()
        ).hexdigest()

    features: dict[str, dict] = {}
    for vid in roster:
        p = profiles[vid]
        mobility = link_model.node_features(vid)
        # Static reliability and observed mobility/links jointly inform choices.
        score = (
            0.20 * p.reliability
            + 0.12 * p.availability
            + 0.28 * mobility["predicted_v2v_success"]
            + 0.25 * mobility["predicted_v2i_success"]
            + 0.15 * mobility["platoon_stability"]
        )
        deputy_score = (
            0.50 * mobility["predicted_v2i_success"]
            + 0.25 * mobility["predicted_v2v_success"]
            + 0.25 * p.reliability
        )
        features[vid] = {
            "vehicle_id": vid,
            "score": round(score, 9),
            "deputy_score": round(deputy_score, 9),
            **{k: round(v, 6) for k, v in mobility.items()},
        }
    ranked = tuple(sorted(roster, key=lambda v: (-features[v]["score"], tie(v), v)))
    selected = ranked[:committee_size]
    deputy_order = tuple(sorted(
        selected, key=lambda v: (-features[v]["deputy_score"], tie(v), v)
    ))
    primary, backup = deputy_order[:2]
    config = CommitteeConfig(
        platoon_id, epoch, round_id, tuple(sorted(selected)),
        f, primary, primary, backup,
    )
    result = CommitteeSelection(
        config=config,
        ranked_members=ranked,
        profile_scores=tuple((vid, features[vid]["score"]) for vid in ranked),
        policy="adaptive_mobility_v1",
    )
    return AdaptiveDecision(
        selection=result,
        features=tuple(features[vid] for vid in ranked),
    )
