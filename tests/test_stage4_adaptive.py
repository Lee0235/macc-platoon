from dataclasses import replace

import pytest

from macc_platoon.adaptive_committee import select_adaptive_committee
from macc_platoon.committee_selection import generate_static_profiles
from macc_platoon.forwarding import build_backup_state, verify_backup_state
from macc_platoon.mobility import (
    MobilityLinkModel, MobilityObservation, synthetic_observations,
)
from macc_platoon.simulation import Scenario, Trial, run_trial


def selection_context(speed_spread=1.2):
    roster = tuple(f"v{i:03d}" for i in range(20))
    profiles = generate_static_profiles(roster, seed=547)
    observations = synthetic_observations(
        roster, profiles, seed=825, speed_dispersion_mps=speed_spread
    )
    return roster, profiles, MobilityLinkModel(observations)


def test_adaptive_members_change_with_speed_dispersion():
    roster, profiles, calm = selection_context(speed_spread=0.0)
    _, _, volatile = selection_context(speed_spread=25.0)
    args = dict(
        roster=roster, profiles=profiles, committee_size=7,
        seed=949, platoon_id="P-01", epoch=1, round_id=1,
    )
    stable = select_adaptive_committee(link_model=calm, **args)
    moving = select_adaptive_committee(link_model=volatile, **args)
    assert stable.selection.config.members != moving.selection.config.members
    assert stable.selection.config.f == moving.selection.config.f == 2
    assert stable.selection.config.quorum == moving.selection.config.quorum == 5
    assert stable.to_wire()["adaptive"] is True
    assert stable.to_wire()["committee_size_adaptation"] is False


def test_same_observation_seed_reproduces_committee_and_scores():
    roster, profiles, model = selection_context()
    kwargs = dict(
        roster=roster, profiles=profiles, link_model=model,
        committee_size=7, seed=949, platoon_id="P-01", epoch=1, round_id=1,
    )
    a = select_adaptive_committee(**kwargs)
    b = select_adaptive_committee(**kwargs)
    assert a.to_wire() == b.to_wire()
    assert a.selection.config.primary_id != a.selection.config.backup_id
    assert set(a.selection.config.members).issubset(roster)


def test_invalid_observations_are_rejected():
    with pytest.raises(ValueError):
        MobilityObservation("v0", float("nan"), 10.0, 0.9)
    with pytest.raises(ValueError):
        MobilityObservation("v0", 0.0, -1.0, 0.9)
    with pytest.raises(ValueError):
        MobilityObservation("v0", 0.0, 10.0, 1.2)
    roster, profiles, model = selection_context()
    with pytest.raises(ValueError):
        select_adaptive_committee(
            roster, profiles, model, 3,
            seed=1, platoon_id="P", epoch=1, round_id=1
        )


def test_mobility_model_affects_packet_delivery_under_same_seed():
    low = run_trial(Scenario(
        strategy="adaptive", seed=42, mobility_link_weight=0.0,
        speed_dispersion_mps=25.0
    ))["summary"]
    high = run_trial(Scenario(
        strategy="adaptive", seed=42, mobility_link_weight=1.0,
        speed_dispersion_mps=25.0
    ), with_packets=True)
    assert high["summary"]["lost_packets"] >= low["lost_packets"]
    assert any(p["effective_delivery_probability"] < 1
               for p in high["packets"])


def test_adaptive_end_to_end_signed_certificate_and_rsu_ack():
    result = run_trial(Scenario(strategy="adaptive", seed=42), with_packets=True)
    summary = result["summary"]
    assert summary["committee_selection_adaptive"] is True
    assert summary["committee_selection_policy"] == "adaptive_mobility_v1"
    assert summary["certified_vote_count"] == summary["quorum"] == 5
    assert summary["certificate_issued"]
    assert summary["certificate_verified_by_rsu"]
    assert summary["report_delivered"] and summary["report_acknowledged"]
    assert summary["backup_sync_attempted"] and summary["backup_sync_validated"]
    assert summary["backup_sync_bytes"] > 0
    assert summary["emergency_delivered_count"] == 1
    assert summary["emergency_first_receive_ms"] < summary["report_first_receive_ms"]
    assert any(p["kind"] == "BACKUP_SYNC" for p in result["packets"])
    assert len(result["certificate"]["votes"]) == 5
    assert result["committee_selection"]["adaptive"] is True


def test_primary_failure_triggers_synced_backup_success():
    s = run_trial(Scenario(strategy="adaptive", primary_failure=True))["summary"]
    assert s["backup_sync_validated"]
    assert s["backup_triggered"]
    assert s["report_delivered"]
    assert s["report_acknowledged"]
    assert s["certificate_verified_by_rsu"]


def test_no_backup_forward_without_authenticated_received_state():
    result = run_trial(Scenario(
        strategy="adaptive", primary_failure=True, backup_sync_failure=True
    ), with_packets=True)
    s = result["summary"]
    assert s["certificate_issued"]
    assert not s["backup_sync_validated"]
    assert not s["backup_triggered"]
    assert not s["report_delivered"]
    assert s["failure_reason"] == "backup_state_unavailable"
    assert all(p["kind"] != "BACKUP_SYNC" for p in result["packets"])


def test_tampered_backup_state_fails_signature_and_quorum():
    trial = Trial(Scenario(strategy="adaptive", seed=42))
    trial.execute()
    assert trial.cert is not None
    assert trial.proposal is not None
    original = build_backup_state(
        trial.proposal.report, trial.config, trial.cert, trial.keys, trial.directory
    )
    assert verify_backup_state(original, trial.config, trial.directory)
    forged_report = replace(original.report, avg_speed_mps=123.0)
    assert not verify_backup_state(
        replace(original, report=forged_report), trial.config, trial.directory
    )
    assert not verify_backup_state(
        replace(original, signature="BAD"), trial.config, trial.directory
    )
    assert not verify_backup_state(
        replace(original, backup_id="unauthorized"), trial.config, trial.directory
    )


def test_emergency_fast_path_is_independent_even_when_quorum_fails():
    s = run_trial(Scenario(strategy="adaptive", v2v_loss=1.0))["summary"]
    assert not s["report_delivered"]
    assert s["emergency_delivered_count"] == 1
    assert s["emergency_unique_ack_count"] == 1


def test_emergency_retries_are_bounded_and_unique():
    no_loss = run_trial(Scenario(strategy="adaptive", seed=42))["summary"]
    assert no_loss["emergency_attempt_count"] == 1
    assert no_loss["emergency_unique_ack_count"] == 1

    loss = run_trial(Scenario(
        strategy="adaptive", seed=4, v2i_loss=0.5,
        emergency_max_retries=2
    ))["summary"]
    assert 1 < loss["emergency_attempt_count"] <= 3
    assert loss["emergency_delivered_count"] == 1
    assert loss["emergency_unique_ack_count"] == 1

    all_lost = run_trial(Scenario(
        strategy="adaptive", seed=4, v2i_loss=1.0,
        emergency_max_retries=2
    ))["summary"]
    assert all_lost["emergency_attempt_count"] == 3
    assert all_lost["emergency_delivered_count"] == 0


def test_fixed_and_direct_baselines_remain_runnable():
    for strategy in ("direct", "aggregation", "quorum", "adaptive"):
        a = run_trial(Scenario(strategy=strategy, seed=101))["summary"]
        b = run_trial(Scenario(strategy=strategy, seed=101))["summary"]
        assert a == b
    assert run_trial(Scenario(strategy="quorum"))["summary"]["report_delivered"]
