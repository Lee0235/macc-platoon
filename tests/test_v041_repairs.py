"""v0.4.1 fixes: correctness, integration and research-fairness regressions."""
from __future__ import annotations

import copy
from dataclasses import replace

import pytest

from macc_platoon.crypto import DemoKeyStore, PublicDirectory
from macc_platoon.codec import canonical, wire_size
from macc_platoon.quorum_policy import quorum_size, validate_signed_quorum
from macc_platoon.stage5.core import Config, IdentityRegistry
from macc_platoon.stage5.protocol import DynamicPlatoonSimulator
from macc_platoon.stage5.network import Network
from macc_platoon.stage5.core import Vehicle, EventQueue
from stage5.protocol import DynamicPlatoonSimulator as LegacyStage5


def test_legacy_path_uses_single_packaged_engine():
    assert LegacyStage5 is DynamicPlatoonSimulator


def test_shared_stage4_authentication_used_by_stage5():
    keys = IdentityRegistry(77, ["V001"])
    packet = keys.sign("V001", {"type": "state", "value": 11})
    assert isinstance(keys.public, PublicDirectory)
    assert keys.public.verify("V001", "STAGE5", packet["body"], packet["signature"])
    assert not keys.public.verify("V001", "VOTE", packet["body"], packet["signature"])
    assert not keys.verify("V001", {**packet, "body": {"value": 12}})


def test_shared_quorum_policy_and_equal_fault_budgets():
    assert quorum_size(4, 1) == 3
    assert quorum_size(7, 1) == 6
    assert quorum_size(7, 2) == 5
    with pytest.raises(ValueError):
        quorum_size(4, 2)
    fixed = DynamicPlatoonSimulator(Config(rounds=1), "fixed").run()
    adaptive = DynamicPlatoonSimulator(Config(rounds=1), "adaptive").run()
    f, a = fixed["per_round"][0], adaptive["per_round"][0]
    assert f["fault_budget"] == a["fault_budget"] == 1
    assert len(f["committee"]) == 7 and f["quorum"] == 6
    assert len(a["committee"]) == 4 and a["quorum"] == 3


def test_full_drain_counts_all_direct_packets_in_slow_radio():
    cfg = Config(rounds=1, n_vehicles=20, v2i_mbps=.01,
                 v2v_mbps=.01, retry_limit=0, simulation_end_mode="drain")
    result = DynamicPlatoonSimulator(cfg, "direct").run()
    assert result["total_generated_packets"] >= 20
    assert result["simulation_complete"]
    assert result["pending_packets"] == 0
    assert result["pending_events"] == 0
    # At least one completion goes beyond the old fixed cutoff (3200 ms).
    assert result["simulation_end_ms"] > cfg.round_period_ms + 2500
    assert result["tx_packets"] >= 20


def test_deadline_reports_backlog_instead_of_claiming_complete():
    cfg = Config(rounds=1, n_vehicles=20, v2i_mbps=.01,
                 v2v_mbps=.01, retry_limit=0, simulation_end_mode="deadline")
    result = DynamicPlatoonSimulator(cfg, "direct").run()
    assert not result["simulation_complete"]
    assert result["pending_events"] > 0
    assert result["pending_packets"] > 0
    assert result["pending_bytes"] > 0
    assert result["total_generated_packets"] >= 20


def test_per_packet_loss_draw_unique_even_on_same_link_and_tag():
    cfg = Config(rounds=1, v2i_loss=.50, retry_limit=0)
    loop = EventQueue()
    v = {"V001": Vehicle("V001", 0, 0, 0)}
    net = Network(loop, cfg, v)
    net.send("V001", "RSU", "test_report", 0, {"p": 1}, lambda ok: None)
    net.send("V001", "RSU", "test_report", 0, {"p": 2}, lambda ok: None)
    loop.drain(100)
    ids = [x.packet_id for x in net.ledger]
    assert len(ids) == len(set(ids)) == 2
    assert net._uniform(0, "V001", "RSU", "test_report", 0, ids[0]) != (
        net._uniform(0, "V001", "RSU", "test_report", 0, ids[1]))


def test_backup_sync_must_verify_signed_payload_and_cert():
    sim = DynamicPlatoonSimulator(Config(rounds=1), "adaptive")
    sim.run()
    state = sim.rounds[0]
    assert state.certificate is not None and state.backup_ready
    packet = sim.identities.sign(state.collector, {
        "type": "backup_sync", "platoon": "P01", "round": 0,
        "epoch": state.epoch, "sender": state.collector,
        "backup": state.backup, "report": state.report,
        "certificate": state.certificate,
        "config_hash": __import__(
            "macc_platoon.stage5.core", fromlist=["digest"]
        ).digest(state.signed_config["body"]),
    })
    assert sim._verify_backup_sync(0, packet)
    tampered = copy.deepcopy(packet)
    tampered["body"]["report"]["mean_speed_cms"] += 100
    assert not sim._verify_backup_sync(0, tampered)
    bad_epoch = copy.deepcopy(packet)
    bad_epoch["body"]["epoch"] += 1
    assert not sim._verify_backup_sync(0, bad_epoch)


def test_unsolicited_backup_confirmation_cannot_enable_failover():
    sim = DynamicPlatoonSimulator(Config(rounds=1), "adaptive")
    sim.events.run(0)
    assert sim.rounds[0].certificate is None
    sim._backup_sync_result(True, 0, None)
    assert not sim.rounds[0].backup_ready
    assert sim.backup_validation_failures == 1


def test_rsu_ack_must_be_signed_and_match_report_digest():
    sim = DynamicPlatoonSimulator(Config(rounds=1), "adaptive")
    sim.run()
    state = sim.rounds[0]
    assert state.acked
    state.acked = False
    sim._receive_report_ack(True, 0, {"body": {
        "type": "report_ack", "round": 0, "report_digest": "fake",
        "recipient": state.collector}}, state.collector)
    assert not state.acked
    good = sim.identities.sign("RSU", {
        "type": "report_ack", "round": 0,
        "report_digest": __import__(
            "macc_platoon.stage5.core", fromlist=["digest"]
        ).digest(state.report), "recipient": state.collector,
    })
    sim._receive_report_ack(True, 0, good, state.collector)
    assert state.acked


def test_signed_quorum_rejects_duplicates_and_forgery():
    participants = ["a","b","c","d"]
    valid = [{"voter": v, "ok": True} for v in participants[:3]]
    assert validate_signed_quorum(valid, participants, 3,
                                  lambda x: x["voter"], lambda x: x["ok"])
    assert not validate_signed_quorum(valid+[valid[0]], participants, 3,
                                      lambda x: x["voter"], lambda x: x["ok"])
    assert not validate_signed_quorum(valid[:2]+[{"voter":"out","ok":True}],
                                      participants, 3, lambda x: x["voter"],
                                      lambda x: x["ok"])


def test_certificate_rejects_forged_fault_budget():
    sim = DynamicPlatoonSimulator(Config(rounds=1), "fixed")
    sim.run()
    state = sim.rounds[0]
    assert sim._verify_certificate(state.report,state.certificate)
    forged = copy.deepcopy(state.certificate)
    forged["config"]["body"]["fault_budget"] = 2
    assert not sim._verify_certificate(state.report,forged)
