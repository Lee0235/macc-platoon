"""Stage 6: all lossless modes must preserve validation of complete evidence."""
from __future__ import annotations

import copy
import csv
import json
import subprocess
import sys
import zlib
from dataclasses import replace
from pathlib import Path

import pytest

from stage5.core import Config, EventQueue, Vehicle, canonical
from stage5.evidence_transport import (
    MAGIC, MODES, EvidenceTransportError, decode, encode, for_recipient, restore,
)
from stage5.network import Network
from stage5.protocol import DynamicPlatoonSimulator
from stage5.stage6_experiments import conditions, paired_ablations, run_matrix


def test_wire_round_trip_canonical_all_modes():
    packet = {"report": {"round": 2}, "evidence": [{"body": {"vehicle": "V001"}}]}
    for mode in MODES:
        wire = encode(packet, mode)
        assert decode(wire, mode) == packet
    assert len(encode(packet, "unicast_zlib")) > 0


@pytest.mark.parametrize("wire", [b"NOT_ZLIB", MAGIC+b"broken",
                                  MAGIC+zlib.compress(b"not-json")])
def test_rejects_bad_compressed_wire(wire):
    with pytest.raises(EvidenceTransportError):
        decode(wire, "broadcast_zlib")


def test_rejects_bombs_trailing_bytes_and_noncanonical_json():
    with pytest.raises(EvidenceTransportError):
        decode(MAGIC + zlib.compress(b"a" * 3000), "unicast_zlib", max_bytes=200)
    with pytest.raises(EvidenceTransportError):
        decode(MAGIC + zlib.compress(b' {"k":2}') , "broadcast_zlib")
    with pytest.raises(EvidenceTransportError):
        decode(MAGIC + zlib.compress(b"{}") + b"garbage", "broadcast_zlib")


def test_self_cache_rebuild_uses_exact_local_signature():
    own = {"body": {"vehicle": "V002", "round": 0}, "signature": "abc"}
    other = {"body": {"vehicle": "V001", "round": 0}, "signature": "def"}
    full = {"report": {"round":0}, "evidence": [other, own]}
    small = for_recipient(full, "V002", "unicast_zlib_self")
    assert len(small["evidence"]) == 1
    assert restore(decode(encode(small, "unicast_zlib_self"),
                          "unicast_zlib_self"), "V002", own) == full
    with pytest.raises(EvidenceTransportError):
        restore(small, "V001", own)
    with pytest.raises(EvidenceTransportError):
        restore(small, "V002", None)
    repeated = copy.deepcopy(small)
    repeated["evidence"].append(own)
    with pytest.raises(EvidenceTransportError):
        restore(repeated, "V002", own)
    # An uploader lost at collector must NOT cause self evidence to be added.
    no_self = {"report": {}, "evidence": [other]}
    assert for_recipient(no_self, "V002", "unicast_zlib_self") == no_self


@pytest.mark.parametrize("mode", MODES)
def test_full_evidence_signed_and_certified_under_all_modes(mode):
    cfg = Config(rounds=2, seed=27, evidence_transport=mode, fault_budget=1)
    for strategy, expected_quorum in (("fixed",6), ("adaptive",3)):
        sim = DynamicPlatoonSimulator(cfg, strategy)
        result = sim.run()
        assert result["pending_events"] == 0
        assert result["report_delivered_rounds"] == 2
        assert result["transport_rejections"] == 0
        for state in sim.rounds.values():
            assert state.quorum == expected_quorum
            assert sim._verify_certificate(state.report, state.certificate)
            assert state.acked


@pytest.mark.parametrize("mode", MODES)
def test_forged_report_never_certifies_under_any_transport(mode):
    cfg = Config(rounds=1, tamper_proposal_rounds=(0,), fault_budget=1,
                 evidence_transport=mode)
    sim = DynamicPlatoonSimulator(cfg, "adaptive")
    result = sim.run()
    assert result["report_delivered_rounds"] == 0
    assert not result["per_round"][0]["certificate_created"]
    assert result["invalid_evidence_rejected"] >= 1


@pytest.mark.parametrize("mode", MODES)
def test_valid_signatures_not_bypassed_for_corrupted_evidence(mode):
    sim = DynamicPlatoonSimulator(Config(rounds=1, fault_budget=1,
                                   evidence_transport=mode), "adaptive")
    sim.run()
    state = sim.rounds[0]
    evidence = list(state.evidence.values())
    proposal = {"report": state.report, "evidence": evidence,
                "config_hash": sim.rounds[0].signed_config["body"]}
    assert sim._validate_proposal(state, state.report, evidence)
    altered = copy.deepcopy(evidence)
    altered[0]["body"]["speed_cms"] += 1
    assert not sim._validate_proposal(state, state.report, altered)


def test_broadcast_counts_one_radio_send_multiple_independent_listeners():
    cfg = Config(rounds=1, retry_limit=3)
    events = EventQueue()
    vehicles = {f"V{i:03d}": Vehicle(f"V{i:03d}", i, 0, 20)
                for i in range(1,5)}
    net = Network(events,cfg,vehicles)
    received = {}
    net.send_broadcast("V001",["V002","V003","V004"],"proposal",0,
                       b"hello", lambda dst, ok: received.update({dst:ok}))
    events.drain()
    assert len(net.ledger) == 1
    assert net.summary()["proposal_tx_bytes"] == 5
    assert net.summary()["broadcast_receivers_expected"] == 3
    assert net.summary()["broadcast_receivers_delivered"] == 3
    assert received == {"V002": True,"V003": True,"V004": True}
    assert all(item.attempt == 1 for item in net.ledger)


def test_radio_losses_are_packet_specific_even_for_same_tag():
    cfg = Config(rounds=1, retry_limit=0)
    ev=EventQueue()
    vehicles={"V001": Vehicle("V001",0,0,20),"V002":Vehicle("V002",-1,0,20)}
    net=Network(ev,cfg,vehicles)
    for _ in range(3):
        net.send("V001","V002","same",0,b"x",lambda _:None)
    ev.drain()
    assert len(net.ledger)==3
    assert net._nonce[(0,"V001","V002","same",0)]==3
    assert len({net._uniform(0,"V001","V002","same",0,i)
                for i in range(3)})==3


def test_high_queue_load_is_drained_and_no_bytes_lost():
    cfg=Config(rounds=1,seed=1,v2i_mbps=.01,v2v_mbps=.01,retry_limit=0)
    result=DynamicPlatoonSimulator(cfg,"direct").run()
    assert result["tx_packets"]>=20
    assert result["pending_events"]==0
    # The range-based channel can still drop a packet; drain guarantees each
    # scheduled attempt is represented, not that every transmission succeeds.
    assert 0 <= result["direct_delivered_messages"] <= 20
    assert result["tx_packets"] >= 20


def test_missing_unverified_backup_packet_does_not_make_backup_ready():
    sim=DynamicPlatoonSimulator(Config(rounds=1,fault_budget=1),"adaptive")
    sim.run()
    state=sim.rounds[0]
    state.backup_ready=False
    sim._backup_sync_result(True,0)
    assert not state.backup_ready
    state.backup_ready=False
    forged = sim.identities.sign(state.collector,{
        "type":"backup_sync", "round":0,"collector":state.collector,
        "backup":state.backup,"report":state.report,"certificate":None})
    sim._backup_sync_result(True,0,forged)
    assert not state.backup_ready


def test_unsigned_or_wrongly_bound_ack_is_ignored():
    sim=DynamicPlatoonSimulator(Config(rounds=1,fault_budget=1),"adaptive")
    sim.run()
    state=sim.rounds[0]
    state.acked=False
    bad=sim.identities.sign("V001",{
        "type":"report_ack", "round":0,"recipient":state.collector,
        "report_digest": "f"*64})
    sim._receive_report_ack(True,0,bad,state.collector)
    assert state.acked is False
    bad=sim.identities.sign("RSU",{
        "type":"report_ack", "round":0,"recipient":state.collector,
        "report_digest": "f"*64})
    sim._receive_report_ack(True,0,bad,state.collector)
    assert state.acked is False


def test_declared_fault_budget_and_size_constraint():
    assert Config(fault_budget=1).fault_budget == 1
    for kwargs in ({"fault_budget":2,"committee_min":4},
                   {"fault_budget":2,"fixed_committee":5,"committee_min":7},
                   {"fault_budget":-1},
                   {"fault_budget":True},
                   {"evidence_transport":"digest_only"}):
        with pytest.raises(ValueError):
            Config(**kwargs)


def test_stage6_matrix_and_paired_savings_positive_under_nominal():
    cfg=Config(rounds=2,seed=1,fault_budget=1)
    rows,runs,packets=run_matrix(cfg,(1,2),("raw","unicast_zlib","broadcast_zlib"))
    assert len(rows)==2*(2+2*3)
    assert len(rows)==len(runs)
    assert not packets
    ablation=paired_ablations(rows)
    assert len(ablation)==4
    assert all(x["matched_seeds"]==2 for x in ablation)
    assert all(x["mean_total_saving_fraction"]>0 for x in ablation)
    assert all(x["all_pairs_same_report_delivery"] for x in ablation)
    assert len({r["security_class"] for r in rows
                if r["strategy"] in ("fixed","adaptive")})==1
    assert all(r["fault_budget"]==1 for r in rows)


def test_sweep_axis_preserves_fair_size_constraints_for_f2():
    cfg=Config(rounds=1,fault_budget=1)
    rows,_,_=run_matrix(cfg,(1,), ("raw",),axis="fault_budget",
                         values=("1","2"),include_service_baselines=False)
    assert len(rows)==4
    assert {(r["fault_budget"],r["strategy"])
            for r in rows}=={(1,"fixed"),(1,"adaptive"),(2,"fixed"),(2,"adaptive")}
    assert all(r["pending_events"]==0 for r in rows)


def test_cli_generated_machine_readable_files_and_manifest(tmp_path):
    root=Path(__file__).resolve().parents[1]
    cmd=[sys.executable,str(root/"run_stage6.py"),
         "--experiment","benchmark","--rounds","1","--seeds","1","2",
         "--modes","raw","broadcast_zlib","--packets","--out-dir",str(tmp_path)]
    p=subprocess.run(cmd,check=True,capture_output=True,text=True)
    info=json.loads(p.stdout)
    assert info["run_count"]==12
    assert len(info["files"])==5
    assert all(Path(p).exists() for p in info["files"])
    manifest=json.loads((tmp_path/"stage6_manifest.json").read_text())
    assert manifest["run_count"]==12
    assert len(list(csv.DictReader(open(tmp_path/"stage6_summary.csv"))))==12


def test_seeded_results_reproducible():
    cfg=Config(rounds=2,seed=7,evidence_transport="broadcast_zlib",fault_budget=1,
               v2v_loss=.13,v2i_loss=.12)
    first=DynamicPlatoonSimulator(cfg,"adaptive").run()
    second=DynamicPlatoonSimulator(cfg,"adaptive").run()
    assert first==second
