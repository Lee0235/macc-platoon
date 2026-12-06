from macc_platoon.simulation import Scenario, run_trial

def test_default_quorum_passes_and_emergency_bypasses_consensus():
    result = run_trial(Scenario())
    metrics = result["summary"]
    assert metrics["certified_vote_count"] == 5
    assert metrics["certificate_issued"]
    assert metrics["certificate_verified_by_rsu"]
    assert metrics["consensus_rejected_vote_count"] == 0
    assert metrics["report_delivered"]
    assert metrics["report_acknowledged"]
    assert metrics["direct_delivered_count"] == 0
    assert metrics["emergency_delivered_count"] == 1
    assert metrics["emergency_first_receive_ms"] < metrics["report_first_receive_ms"]
    assert metrics["v2v_bytes"] > 0
    assert metrics["v2i_uplink_bytes"] > 0
    assert metrics["message_type_bytes"]["PROPOSAL_WITH_EVIDENCE"] > 0

def test_all_three_strategies_run_reproducibly():
    for strategy in ("direct", "aggregation", "leader", "quorum"):
        a = run_trial(Scenario(strategy=strategy, seed=11))["summary"]
        b = run_trial(Scenario(strategy=strategy, seed=11))["summary"]
        assert a == b
        if strategy == "direct":
            assert a["direct_delivered_count"] == 20
            assert not a["report_delivered"]
        else:
            assert a["report_delivered"]

def test_primary_failure_causes_backup_forward():
    metrics = run_trial(Scenario(primary_failure=True))["summary"]
    assert metrics["backup_triggered"]
    assert metrics["report_delivered"]
    assert metrics["report_acknowledged"]

def test_high_loss_can_cause_failure_without_falsifying_success():
    summary = run_trial(Scenario(v2v_loss=1.0))["summary"]
    assert not summary["report_delivered"]
    assert summary["certified_vote_count"] == 0
    assert summary["failure_reason"].startswith("aggregation_failed")

def test_wire_trace_and_config_present():
    res = run_trial(Scenario(seed=1), with_packets=True)
    assert res["packets"]
    assert res["certificate"]["votes"]
    assert res["report"]["merkle_root"]
    assert res["config"]["n_vehicles"] == 20


def test_consensus_v1_selects_committee_deterministically_and_reports_it():
    first = run_trial(Scenario(seed=101), with_packets=True)
    second = run_trial(Scenario(seed=101), with_packets=True)
    summary = first["summary"]
    assert summary["committee_selection_policy"] == "static_weighted_profile_v1"
    assert summary["committee_selection_adaptive"] is False
    assert len(summary["committee_members"]) == 7
    assert set(summary["committee_members"]).issubset(
        {f"v{i:03d}" for i in range(20)}
    )
    assert summary["leader_id"] == summary["primary_id"]
    assert summary["backup_id"] != summary["primary_id"]
    assert summary["committee_members"] == second["summary"]["committee_members"]
    assert first["committee_selection"] == second["committee_selection"]
    assert summary["certified_vote_count"] == summary["quorum"] == 5
