"""Stage 5 protocol-level regression tests with real signature checks."""
import copy
import json
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from stage5.core import (
    Config, EventQueue, IdentityRegistry, MobilityChange, Vehicle,
    canonical, digest, merkle_root, percentile,
)
from stage5.network import Network
from stage5.protocol import DynamicPlatoonSimulator
from stage5.scenarios import config_from_json, scenario
from stage5.experiments import run_experiment, paired_total_savings


def test_event_queue_stable_order_and_schedule():
    q, trace = EventQueue(), []
    q.at(5, lambda: trace.append("first"))
    q.at(5, lambda: trace.append("second"))
    q.run(5)
    assert trace == ["first", "second"]
    assert q.now_ms == 5
    with pytest.raises(ValueError):
        q.at(4, print)


def test_validation_rejects_bad_configuration():
    with pytest.raises(ValueError):
        Config(v2v_loss=1.0)
    with pytest.raises(ValueError):
        Config(collection_window_ms=500)
    with pytest.raises(ValueError):
        Config(committee_min=0)
    with pytest.raises(ValueError):
        MobilityChange(100, "V001", "speed")


def test_merkle_is_order_sensitive_and_deterministic():
    a, b = {"body": "alpha"}, {"body": "beta"}
    assert merkle_root([a, b]) == merkle_root([a, b])
    assert merkle_root([a, b]) != merkle_root([b, a])
    assert len(merkle_root([])) == 64


def test_real_ed25519_sign_verify_rejects_tampering():
    keys = IdentityRegistry(42, ["V001", "V002"])
    signed = keys.sign("V001", {"type": "vote", "data": "good"})
    assert keys.verify("V001", signed)
    altered = copy.deepcopy(signed)
    altered["body"]["data"] = "bad"
    assert not keys.verify("V001", altered)
    assert not keys.verify("V002", signed)


def test_network_one_shared_queue_and_accounting():
    cfg = Config(rounds=1, radio_overhead_ms=2.0, v2v_loss=0)
    clock = EventQueue()
    vehicles = {"V001": Vehicle("V001", 0, 0, 10),
                "V002": Vehicle("V002", -10, 0, 10),
                "V003": Vehicle("V003", -20, 0, 10)}
    net = Network(clock, cfg, vehicles)
    done = []
    net.send("V001", "V002", "sample", 0, {"a": 4}, done.append, retries=0)
    net.send("V003", "V002", "sample2", 0, {"a": 5}, done.append, retries=0)
    clock.run(100)
    assert done == [True, True]
    assert net.ledger[1].queue_ms > 0
    assert net.summary()["v2v_tx_bytes"] == len(canonical({"a":4}))*2
    assert net.summary()["tx_packets"] == 2


def test_network_out_of_range_retransmissions_counted():
    cfg = Config(rounds=1, v2v_range_m=2, retry_limit=2)
    clock = EventQueue()
    vehicles = {"V001": Vehicle("V001", 0, 0, 10),
                "V002": Vehicle("V002", -100, 0, 10)}
    net = Network(clock, cfg, vehicles)
    outcomes = []
    net.send("V001", "V002", "sample", 0, {"data": 3}, outcomes.append)
    clock.run(100)
    assert outcomes == [False]
    assert net.summary()["tx_packets"] == 3
    assert net.summary()["retransmissions"] == 2
    assert all(p.reason == "out_of_range" for p in net.ledger)


def test_four_strategies_complete_nominal_round():
    for method in ("direct", "aggregation", "fixed", "adaptive"):
        result = DynamicPlatoonSimulator(Config(rounds=1), method).run()
        assert result["tx_bytes"] > 0
        assert result["attempts_failed"] >= 0
        if method == "direct":
            assert result["direct_delivered_messages"] == 20
            assert result["direct_ack_messages"] == 20
        else:
            assert result["report_delivered_rounds"] == 1
            assert result["report_ack_rounds"] == 1
        if method in ("fixed", "adaptive"):
            assert result["per_round"][0]["certificate_created"]


def test_adaptive_committee_smaller_than_fixed_default():
    cfg = Config(rounds=1)
    fixed = DynamicPlatoonSimulator(cfg, "fixed").run()
    adaptive = DynamicPlatoonSimulator(cfg, "adaptive").run()
    assert len(fixed["per_round"][0]["committee"]) == 7
    assert len(adaptive["per_round"][0]["committee"]) == 4
    assert adaptive["per_round"][0]["quorum"] == 3
    assert adaptive["tx_bytes"] > 0  # no forced advantage assertion


def test_adaptive_increases_size_for_adverse_links():
    cfg = Config(rounds=1, v2i_loss=.2, v2v_loss=.2)
    result = DynamicPlatoonSimulator(cfg, "adaptive").run()
    assert len(result["per_round"][0]["committee"]) == 7
    # Both Fixed and Adaptive assume f=1: a seven-member committee then needs six votes.
    assert result["per_round"][0]["quorum"] == 6


def test_nominal_reproducible_metrics_and_choices():
    cfg = Config(seed=2026, rounds=3)
    a = DynamicPlatoonSimulator(cfg, "adaptive").run()
    b = DynamicPlatoonSimulator(cfg, "adaptive").run()
    assert a == b


def test_mobility_change_epoch_and_new_committee():
    cfg = Config(rounds=3, mobility_changes=(
        MobilityChange(600, "V001", "leave"),
        MobilityChange(1300, "V001", "join")))
    results = DynamicPlatoonSimulator(cfg, "adaptive").run()
    assert [item["expected"] for item in results["per_round"]] == [20,19,20]
    assert [item["epoch"] for item in results["per_round"]] == [1,2,3]
    assert [x["action"] for x in results["membership_log"]] == ["leave","join"]


def test_speed_change_updates_position_without_teleportation():
    vehicle = Vehicle("V007", 5, 0, 20)
    before = vehicle.position(1500)
    vehicle.update_speed(1500, 30)
    assert vehicle.position(1500) == before
    assert vehicle.position(2500) == before + 30


def test_primary_fails_and_backup_really_takes_over():
    cfg = Config(rounds=1, fail_primary_rounds=(0,))
    result = DynamicPlatoonSimulator(cfg, "adaptive").run()
    assert result["report_delivered_rounds"] == 1
    assert result["per_round"][0]["failover_used"]
    assert result["per_round"][0]["backup_synced"]
    assert result["failover_count"] == 1
    assert result["drop_reasons"].get("injected_failure", 0) > 0


def test_backup_with_no_synced_certificate_must_not_forward():
    cfg = Config(rounds=1, fail_primary_rounds=(0,), fail_backup_sync_rounds=(0,))
    result = DynamicPlatoonSimulator(cfg, "adaptive").run()
    assert result["report_delivered_rounds"] == 0
    assert not result["per_round"][0]["backup_synced"]
    assert result["failover_count"] == 0


def test_invalid_proposal_blocks_certification_but_emergency_works():
    cfg = Config(rounds=1, tamper_proposal_rounds=(0,),
                 emergencies=((0, "V005"),))
    result = DynamicPlatoonSimulator(cfg, "adaptive").run()
    assert result["per_round"][0]["outcome"] == "quorum_timeout"
    assert not result["per_round"][0]["certificate_created"]
    assert result["emergency_generated"] == 1
    assert result["emergency_delivered"] == 1


def test_equivocating_signed_votes_are_not_counted():
    cfg = Config(rounds=1, malicious_ids=("V001","V002","V003"),
                 equivocate_rounds=(0,))
    result = DynamicPlatoonSimulator(cfg, "fixed").run()
    assert result["invalid_votes_rejected"] >= 1
    assert result["per_round"][0]["votes"] < result["per_round"][0]["quorum"]
    assert not result["per_round"][0]["certificate_created"]


def test_signed_certificate_rejected_when_tampered():
    sim = DynamicPlatoonSimulator(Config(rounds=1), "adaptive")
    sim.run()
    round_state = sim.rounds[0]
    report, cert = round_state.report, round_state.certificate
    assert sim._verify_certificate(report, cert)
    forged = copy.deepcopy(cert)
    forged["votes"][0]["body"]["report_digest"] = "f" * 64
    assert not sim._verify_certificate(report, forged)
    forged = copy.deepcopy(cert)
    forged["config"]["body"]["quorum"] = 1
    assert not sim._verify_certificate(report, forged)


def test_committee_rejects_duplicate_voter_and_bad_config():
    sim = DynamicPlatoonSimulator(Config(rounds=1), "fixed")
    sim.run()
    state = sim.rounds[0]
    assert sim._verify_certificate(state.report, state.certificate)
    fake = copy.deepcopy(state.certificate)
    fake["votes"].append(copy.deepcopy(fake["votes"][0]))
    assert not sim._verify_certificate(state.report, fake)
    fake = copy.deepcopy(state.certificate)
    fake["config"] = sim.identities.sign("V001", fake["config"]["body"])
    assert not sim._verify_certificate(state.report, fake)


def test_insufficient_committee_never_forms_cert():
    res = DynamicPlatoonSimulator(Config(n_vehicles=3, rounds=1), "adaptive").run()
    assert res["per_round"][0]["outcome"] == "insufficient_committee"
    assert res["report_delivered_rounds"] == 0


def test_replay_packet_rejected_at_rsu():
    res = DynamicPlatoonSimulator(Config(rounds=1,
        emergencies=((0, "V005"),), replay_emergency_rounds=(0,)), "adaptive").run()
    assert res["emergency_generated"] == 1
    assert res["emergency_delivered"] == 1
    assert res["replays_rejected"] == 1


def test_direct_emergency_not_transmitted_twice():
    sim = DynamicPlatoonSimulator(Config(rounds=1, emergencies=((0,"V005"),)), "direct")
    res = sim.run()
    assert res["emergency_generated"] == 1
    assert res["emergency_delivered"] == 1
    assert res["direct_delivered_messages"] == 20
    # The event is carried by direct_state, not by a redundant bypass packet.
    assert not any(x["tag"] == "emergency" for x in sim.network.packet_records())
    assert sum(p["tag"] == "direct_state" and p["src"] == "V005"
               for p in sim.network.packet_records()) == 1


def test_network_partition_suppresses_deliveries():
    cfg = Config(rounds=1, rsu_x_m=10000, v2i_range_m=10,
                 retry_limit=0)
    res = DynamicPlatoonSimulator(cfg, "direct").run()
    assert res["direct_delivered_messages"] == 0
    assert res["drop_reasons"].get("out_of_range",0) >= 20


def test_aggregation_has_no_certificate():
    sim = DynamicPlatoonSimulator(Config(rounds=1), "aggregation")
    res = sim.run()
    assert sim.rounds[0].certificate is None
    assert res["report_delivered_rounds"] == 1


def test_paired_experiments_count_and_savings_not_invented():
    cfg = Config(rounds=1)
    runs, rows, packets = run_experiment(
        cfg, ("direct","adaptive"), (1,2,3), "nominal", collect_packets=True)
    assert len(rows) == 6 and len(runs) == 6
    assert len(packets) > 0
    outcome = paired_total_savings(rows)
    assert outcome["pairs"] == 3
    assert outcome["mean_fraction"] < 0  # full evidence is costly in current model


def test_scenario_json_roundtrip_and_unknown_keys():
    cfg = scenario("mobility", seed=1, rounds=3)
    same = config_from_json(cfg.public())
    assert same == cfg
    with pytest.raises(ValueError):
        config_from_json({"something_fake":1})


def test_no_hidden_randomness_from_network():
    cfg = Config(rounds=1, v2v_loss=.25, v2i_loss=.25)
    a = DynamicPlatoonSimulator(cfg, "fixed").run()
    b = DynamicPlatoonSimulator(cfg, "fixed").run()
    assert a["drop_reasons"] == b["drop_reasons"]
    assert a["tx_bytes"] == b["tx_bytes"]


def test_cli_writes_machine_readable_results(tmp_path):
    root_path = Path(__file__).resolve().parents[1]
    cmd = [
        sys.executable, str(root_path/"run_stage5.py"),
        "--scenario", "nominal", "--rounds", "1",
        "--seeds", "1", "2", "--strategies", "direct", "adaptive",
        "--out-dir", str(tmp_path), "--packets",
    ]
    p = subprocess.run(cmd, check=True, capture_output=True, text=True)
    body = json.loads(p.stdout)
    assert body["runs"] == 4
    assert len(body["files"]) == 3
    assert all(Path(file).exists() for file in body["files"])


def test_inflight_packet_fails_if_vehicle_leaves_during_radio_queue():
    cfg = Config(rounds=1, retry_limit=0, radio_overhead_ms=10)
    ev = EventQueue()
    v = {"V001": Vehicle("V001",0,0,20), "V002": Vehicle("V002",-5,0,20)}
    net = Network(ev,cfg,v)
    final = []
    net.send("V001","V002","test",0,{"m":"x"},final.append)
    ev.at(2, setattr, v["V002"], "active", False)
    ev.run(50)
    assert final == [False]
    assert net.ledger[0].reason == "offline"


def test_invalid_vehicle_signature_not_added_to_aggregation_evidence():
    sim = DynamicPlatoonSimulator(Config(rounds=1), "aggregation")
    sim.events.run(0)
    state = sim.rounds[0]
    valid = sim._make_vehicle_message("V002", 0)
    damaged = copy.deepcopy(valid)
    damaged["body"]["speed_cms"] += 2500
    assert sim.identities.verify("V002", valid)
    assert not sim.identities.verify("V002", damaged)
    previous = dict(state.evidence)
    sim._collect_evidence(True, 0, damaged)
    assert state.evidence == previous


def test_rsu_never_accepts_forged_report_signature():
    sim = DynamicPlatoonSimulator(Config(rounds=1), "adaptive")
    sim.run()
    state = sim.rounds[0]
    old_rejects = sim.rejected_invalid_certificates
    packet = sim.identities.sign(state.collector, {
        "type": "platoon_report", "sender": state.collector, "round": 0,
        "report": state.report, "certificate": state.certificate,
    })
    fake = copy.deepcopy(packet)
    fake["body"]["report"]["mean_speed_cms"] += 1
    sim._rsu_receive_report(True, 0, fake)
    assert sim.rejected_invalid_certificates == old_rejects + 1
