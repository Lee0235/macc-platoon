import pytest

from macc_platoon.committee_selection import (
    MemberProfile, generate_static_profiles, select_committee,
)
from macc_platoon.models import CommitteeConfig


def test_static_committee_selection_is_reproducible_and_has_safe_quorum():
    roster = tuple(f"v{i}" for i in range(10))
    profiles = generate_static_profiles(roster, seed=19)
    first = select_committee(
        roster, profiles, 7, seed=55, platoon_id="P", epoch=1, round_id=2
    )
    second = select_committee(
        roster, profiles, 7, seed=55, platoon_id="P", epoch=1, round_id=2
    )
    assert first.config == second.config
    assert first.ranked_members == second.ranked_members
    assert set(first.config.members).issubset(roster)
    assert set(first.config.members) == set(first.ranked_members[:7])
    assert first.config.f == 2
    assert first.config.quorum == 5
    assert first.config.primary_id in first.config.members
    assert first.config.backup_id in first.config.members
    assert first.config.primary_id != first.config.backup_id
    assert first.config.leader_id == first.config.primary_id
    assert first.to_wire()["adaptive"] is False


def test_selection_prefers_high_static_scores_and_uses_distinct_deputies():
    roster = tuple(f"v{i}" for i in range(10))
    profiles = {
        member: MemberProfile(
            vehicle_id=member,
            reliability=i / 10,
            availability=0.8,
            link_quality=0.8,
            compute_capacity=0.8,
            residual_energy=0.8,
        )
        for i, member in enumerate(roster)
    }
    result = select_committee(
        roster, profiles, 4, seed=7, platoon_id="P", epoch=0, round_id=0
    )
    assert set(result.config.members) == {"v6", "v7", "v8", "v9"}
    assert result.ranked_members[0] == "v9"
    assert result.config.primary_id == "v9"
    assert result.config.backup_id == "v8"
    assert result.config.f == 1
    assert result.config.quorum == 3


def test_profile_generation_is_deterministic_and_bounded():
    roster = ("v0", "v1", "v2", "v3")
    a = generate_static_profiles(roster, seed=1)
    b = generate_static_profiles(roster, seed=1)
    c = generate_static_profiles(roster, seed=2)
    assert a == b
    assert a != c
    for profile in a.values():
        for field in ("reliability", "availability", "link_quality",
                      "compute_capacity", "residual_energy"):
            assert 0.0 <= getattr(profile, field) <= 1.0


def test_invalid_roster_profiles_size_and_fault_bound_rejected():
    roster = ("v0", "v1", "v2", "v3", "v4")
    profiles = generate_static_profiles(roster, seed=3)
    with pytest.raises(ValueError, match="unique"):
        select_committee(("v0", "v0", "v1", "v2"), profiles, 4,
                         seed=1, platoon_id="P", epoch=0, round_id=0)
    with pytest.raises(ValueError, match="cover exactly"):
        select_committee(roster, {"v0": profiles["v0"]}, 4,
                         seed=1, platoon_id="P", epoch=0, round_id=0)
    with pytest.raises(ValueError, match="committee_size"):
        select_committee(roster, profiles, 3,
                         seed=1, platoon_id="P", epoch=0, round_id=0)
    with pytest.raises(ValueError, match="3f"):
        select_committee(roster, profiles, 4, f=2,
                         seed=1, platoon_id="P", epoch=0, round_id=0)
    with pytest.raises(ValueError, match="Leader"):
        CommitteeConfig("P", 0, 0, ("v0", "v1", "v2", "v3"), 1,
                        "outsider", "v0", "v1")


def test_profile_rejects_nan_and_out_of_range_values():
    with pytest.raises(ValueError, match="reliability"):
        MemberProfile("v0", float("nan"), .8, .8, .8, .8)
    with pytest.raises(ValueError, match="availability"):
        MemberProfile("v0", .8, 1.1, .8, .8, .8)
