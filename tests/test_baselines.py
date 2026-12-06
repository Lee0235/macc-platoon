from macc_platoon.simulation import Scenario, run_trial


def packet_kinds(result):
    return [packet["kind"] for packet in result["packets"]]


def test_direct_sends_each_source_once_and_prioritizes_emergency_without_duplicate():
    result = run_trial(Scenario(strategy="direct", seed=42), with_packets=True)
    summary = result["summary"]
    kinds = packet_kinds(result)
    assert kinds.count("DIRECT_STATUS") == 20
    assert "EMERGENCY" not in kinds
    assert summary["direct_delivered_count"] == 20
    assert summary["direct_delivery_ratio"] == 1.0
    assert summary["direct_all_acknowledged"]
    assert summary["direct_ack_count"] == 20
    assert summary["emergency_delivered_count"] == 1
    assert summary["emergency_ack_count"] == 1
    assert summary["emergency_first_receive_ms"] is not None
    # Priority scheduling puts the urgent signed status first on V2I.
    first_uplink = next(p for p in result["packets"]
                        if p["channel"] == "V2I" and p["sender"] != "RSU")
    assert first_uplink["kind"] == "DIRECT_STATUS"


def test_aggregation_has_n_minus_one_v2v_inputs_one_report_and_no_votes():
    result = run_trial(Scenario(strategy="aggregation", seed=42), with_packets=True)
    summary = result["summary"]
    kinds = packet_kinds(result)
    assert kinds.count("AGGREGATION_INPUT") == 19
    assert kinds.count("AGGREGATED_REPORT") == 1
    assert "SIGNED_VOTE" not in kinds
    assert "PROPOSAL_WITH_EVIDENCE" not in kinds
    assert "CERTIFIED_REPORT" not in kinds
    assert summary["certified_vote_count"] == 0
    assert summary["report_delivered"]
    assert summary["report_acknowledged"]
    assert summary["backup_triggered"] is False
    assert summary["source_messages_delivered_count"] == 20
    assert summary["aggregate_report_wire_bytes"] > 0
    assert summary["aggregate_payload_reduction_ratio"] > 0


def test_leader_is_backward_compatible_alias_for_aggregation():
    leader = run_trial(Scenario(strategy="leader", seed=3))["summary"]
    aggregation = run_trial(Scenario(strategy="aggregation", seed=3))["summary"]
    assert leader == aggregation
    assert leader["strategy"] == "aggregation"


def test_aggregation_baseline_does_not_claim_backup_recovery():
    summary = run_trial(Scenario(strategy="aggregation", primary_failure=True))["summary"]
    assert not summary["report_delivered"]
    assert not summary["backup_triggered"]
    assert summary["failure_reason"] == "aggregation_leader_failure_injected"
    # Independent emergency bypass remains available even if aggregate leader fails.
    assert summary["emergency_delivered_count"] == 1


def test_direct_and_aggregation_measure_delivery_with_different_semantics():
    direct = run_trial(Scenario(strategy="direct", seed=9))["summary"]
    aggregate = run_trial(Scenario(strategy="aggregation", seed=9))["summary"]
    assert direct["report_delivered"] is False  # no single aggregate report exists
    assert direct["source_message_delivery_ratio"] == 1.0
    assert aggregate["report_delivered"] is True
    assert aggregate["source_message_delivery_ratio"] == 1.0
    # Aggregation reduces V2I report traffic but adds V2V collection traffic.
    assert aggregate["v2i_uplink_bytes"] < direct["v2i_uplink_bytes"]
    assert aggregate["aggregation_input_bytes"] > 0


def test_direct_packet_loss_is_reflected_in_delivery_and_ack_metrics():
    summary = run_trial(Scenario(strategy="direct", seed=2, v2i_loss=1.0))["summary"]
    assert summary["total_bytes"] > 0  # dropped sends still consume modeled bytes
    assert summary["direct_delivered_count"] == 0
    assert summary["direct_ack_count"] == 0
    assert summary["direct_all_acknowledged"] is False
    assert summary["emergency_delivered_count"] == 0


def test_aggregation_v2v_loss_fails_coverage_but_emergency_bypass_survives():
    summary = run_trial(
        Scenario(strategy="aggregation", seed=2, v2v_loss=1.0)
    )["summary"]
    assert summary["aggregation_input_packets"] == 19
    assert summary["aggregation_input_bytes"] > 0
    assert not summary["report_delivered"]
    assert summary["source_message_delivery_ratio"] == 0.0
    assert summary["emergency_delivered_count"] == 1
