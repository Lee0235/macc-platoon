"""Stage 7 checks: bounded recovery, signed evidence, CPU and radio realism limits."""
import copy
import csv
import json
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from stage5.core import Config, EventQueue, Vehicle
from stage5.evidence_transport import encode, decode, EvidenceTransportError
from stage5.protocol import DynamicPlatoonSimulator
from stage5.network import Network
from stage5.recovery import EvidenceRecovery, fragment, parse_fragment
from stage5.scenarios import scenario
from stage5.stage7_experiments import (
    STAGE7_MODES, export_stage7, override, run_stage7_matrix)
from macc_platoon.stage5.trace_model import NetworkTrace, load_mobility


def make_network(cfg):
    ev = EventQueue()
    vehicles = {f"V{i:03d}": Vehicle(f"V{i:03d}", -5*i, 0, 22)
                for i in range(1, 5)}
    net = Network(ev, cfg, vehicles)
    return ev, net


@pytest.mark.parametrize("mode", ("broadcast_zlib_nack", "broadcast_zlib_fallback"))
@pytest.mark.parametrize("strategy", ("fixed", "adaptive"))
def test_full_signed_evidence_certification_in_nominal(mode, strategy):
    sim = DynamicPlatoonSimulator(Config(rounds=2, evidence_transport=mode), strategy)
    result = sim.run()
    assert result["report_delivered_rounds"] == 2
    assert result["pending_events"] == 0
    assert result["recovery_completed_receivers"] > 0
    assert result["recovery_invalid_fragments"] == 0
    assert all(sim._verify_certificate(state.report, state.certificate)
               for state in sim.rounds.values())


@pytest.mark.parametrize("mode", ("broadcast_zlib_nack", "broadcast_zlib_fallback"))
def test_corrupt_proposal_rejected_through_recovery(mode):
    cfg = Config(rounds=1, evidence_transport=mode,
                 tamper_proposal_rounds=(0,), recovery_chunk_bytes=300)
    result = DynamicPlatoonSimulator(cfg, "adaptive").run()
    assert result["report_delivered_rounds"] == 0
    assert result["invalid_evidence_rejected"] > 0


def test_exact_fragments_restore_original_compressed_wire():
    wire = encode({"report": {"a": 123}, "evidence": [{"key": "v"}]},
                  "broadcast_zlib_nack")
    parts = fragment(wire, 64)
    assert all(parse_fragment(p)[1] == len(parts) for p in parts)
    reassembled = b"".join(parse_fragment(p)[3] for p in parts)
    assert reassembled == wire
    assert decode(reassembled, "broadcast_zlib_nack")["report"]["a"] == 123
    with pytest.raises(ValueError):
        parse_fragment(b"bad")
    altered = b"X" + parts[0][1:]
    with pytest.raises(ValueError):
        parse_fragment(altered)
    with pytest.raises(ValueError):
        fragment(wire, 10)


def test_forged_chunks_cannot_vote_or_repair():
    cfg = Config(rounds=1, evidence_transport="broadcast_zlib_nack",
                 recovery_chunk_bytes=64)
    sim = DynamicPlatoonSimulator(cfg, "fixed")
    result = sim.run()
    sess = sim.recovery_sessions[0]
    target = sess.destinations[0]
    before = result["per_round"][0]["votes"]
    bad = bytearray(sess.pieces[0])
    bad[-1] ^= 42
    sess.receivers[target].delivered = False
    sess.receivers[target].chunks.clear()
    sess._accept(target, bytes(bad))
    for chunk in sess.pieces[1:]:
        sess._accept(target, chunk)
    assert not sess.receivers[target].delivered
    assert sess.invalid_fragments > 0
    assert before == result["per_round"][0]["votes"]


def test_spoofed_nack_and_replay_are_rejected():
    cfg = Config(rounds=1, evidence_transport="broadcast_zlib_nack",
                 recovery_chunk_bytes=128)
    sim = DynamicPlatoonSimulator(cfg, "adaptive")
    sim.run()
    sess = sim.recovery_sessions[0]
    uid = sess.destinations[0]
    target = sess.receivers[uid]
    target.delivered = False
    target.nack_sent = 1
    packet = sim.identities.sign(uid, {
        "type": "proposal_nack", "round": 0, "collector": sess.collector,
        "receiver": uid, "digest": sess.digest, "missing": [0], "request": 1})
    malformed = copy.deepcopy(packet)
    malformed["body"]["missing"] = [99999]
    sess._nack_arrival(True, uid, malformed)
    assert sess.invalid_controls == 1
    sess._nack_arrival(True, uid, packet)
    count = sess.repair_packets
    sess._nack_arrival(True, uid, packet)
    assert sess.repair_packets == count
    assert sess.invalid_controls == 2
    forged = sim.identities.sign("V001", packet["body"])
    sess._nack_arrival(True, uid, forged)
    assert sess.invalid_controls == 3


def test_control_ack_rejected_when_wrong_signer():
    sim = DynamicPlatoonSimulator(
        Config(rounds=1, evidence_transport="broadcast_zlib_nack"), "adaptive")
    sim.run()
    session = sim.recovery_sessions[0]
    receiver = session.destinations[0]
    session.acknowledged.discard(receiver)
    fake = sim.identities.sign("RSU", {
        "type": "proposal_recovery_ack", "round": 0,
        "collector": session.collector, "receiver": receiver, "digest": session.digest})
    session._ack(True, receiver, fake)
    assert receiver not in session.acknowledged
    assert session.invalid_controls == 1


def test_recovery_uses_bounded_nacks_and_does_not_hang_when_links_fail():
    cfg = Config(rounds=1, evidence_transport="broadcast_zlib_nack",
                 v2v_loss=.98, retry_limit=0, recovery_chunk_bytes=128,
                 recovery_nack_rounds=2)
    result = DynamicPlatoonSimulator(cfg, "fixed").run()
    assert result["pending_events"] == 0
    assert result["recovery_nacks_sent"] <= 6*2
    assert result["recovery_fallback_packets"] == 0


def test_recovery_improves_fixed_loss_case_seed_1():
    cfg = scenario("loss", seed=1, rounds=4)
    plain = DynamicPlatoonSimulator(replace(cfg, evidence_transport="broadcast_zlib"),
                                    "fixed").run()
    recovered = DynamicPlatoonSimulator(
        replace(cfg, evidence_transport="broadcast_zlib_nack"), "fixed").run()
    assert recovered["report_delivered_rounds"] > plain["report_delivered_rounds"]
    assert recovered["recovery_repair_packets"] > 0
    assert recovered["tx_bytes"] > plain["tx_bytes"]


def test_codec_cost_serializes_and_delays_proposal():
    base = Config(rounds=1, evidence_transport="broadcast_zlib_nack")
    slow = replace(base, compression_us_per_kb=6000,
                   decompression_us_per_kb=2000)
    a = DynamicPlatoonSimulator(base, "adaptive").run()
    b = DynamicPlatoonSimulator(slow, "adaptive").run()
    assert b["codec_compression_cpu_ms"] > 0
    assert b["codec_decompression_cpu_ms"] > 0
    assert b["report_latency_p95_ms"] > a["report_latency_p95_ms"]
    assert b["report_delivered_rounds"] == a["report_delivered_rounds"]
    assert a["codec_total_cpu_ms"] == 0


def test_packet_overhead_and_deterministic_backoff():
    config = Config(rounds=1, radio_model="csma_approx", retry_limit=0)
    def measurement():
        event, net = make_network(config)
        net.send("V001", "V002", "test", 0, b"z"*120,
                 lambda ok: None, retries=0)
        event.drain()
        return net.summary(), net.ledger[0]
    first, record = measurement()
    second, other = measurement()
    assert first == second
    assert record.phy_bytes == 120 + config.mac_header_bytes
    assert record.mac_contention_ms >= config.difs_us/1000
    assert first["phy_tx_bytes"] > first["tx_bytes"]
    assert record.airtime_ms > 120*8/(config.v2v_mbps*1000)
    assert other.mac_contention_ms == record.mac_contention_ms


def test_gilbert_elliott_reproducible_and_can_block_all():
    cfg = Config(rounds=1, loss_model="gilbert_elliott",
                 ge_good_to_bad=1, ge_bad_to_good=0,
                 ge_loss_bad=1, ge_loss_good=1, retry_limit=0)
    def sequence():
        events, net = make_network(cfg)
        for _ in range(8):
            net.send("V001", "V002", "state_upload", 0, b"abc", lambda _: None)
        events.drain()
        return [x.success for x in net.ledger]
    assert sequence() == [False]*8


def write_network_trace(p):
    p.write_text("time_ms,src,dst,loss_probability,rate_mbps,propagation_ms\n"
                 "0,*,*,0.0,6,1.0\n"
                 "20,*,*,0.999,3,2.0\n", encoding="utf-8")


def test_network_trace_profile_and_sha(tmp_path):
    source = tmp_path / "link_profile.csv"
    write_network_trace(source)
    trace = NetworkTrace(source)
    assert trace.at("V001", "V002", 10).rate_mbps == 6
    assert trace.at("V001", "V002", 25).rate_mbps == 3
    cfg = Config(rounds=1, radio_model="trace", network_trace_path=str(source),
                 retry_limit=0)
    events, net = make_network(cfg)
    net.send("V001", "V002", "test", 0, b"a", lambda _:None)
    events.at(25, net.send, "V001", "V002", "later", 0, b"b",
              lambda _:None, 0)
    events.drain()
    assert net.ledger[0].success
    assert not net.ledger[1].success
    assert net.summary()["network_trace_sha256"] == trace.sha256


def test_trace_missing_link_refuses_invented_sample(tmp_path):
    path = tmp_path / "trace.csv"
    path.write_text("time_ms,src,dst,loss_probability,rate_mbps,propagation_ms\n"
                    "0,V001,V003,0,2,1\n")
    trace = NetworkTrace(path)
    with pytest.raises(ValueError, match="missing network sample"):
        trace.at("V001", "V002", 0)


@pytest.mark.parametrize("content", [
    "time_ms,src,dst,loss_probability,rate_mbps,propagation_ms\n0,*,*,1.0,2,1\n",
    "time_ms,src,dst,loss_probability,rate_mbps,propagation_ms\n0,*,*,0,-1,1\n",
    "time_ms,src,dst,loss_probability,rate_mbps,propagation_ms\n0,*,*,0,2,1\n0,*,*,0,2,1\n",
    "time_ms,src,dst,loss_probability,rate_mbps,propagation_ms\n0,*,*,NaN,2,1\n",
])
def test_trace_rejects_malformed_input(tmp_path, content):
    path = tmp_path / "invalid.csv"
    path.write_text(content)
    with pytest.raises(ValueError):
        NetworkTrace(path)


def test_external_mobility_trace_changes_role_positions(tmp_path):
    path = tmp_path / "mobility.csv"
    path.write_text(
        "time_ms,vehicle_id,x_m,speed_mps,active\n"
        "0,V001,35,5,true\n"
        "150,V001,45,7,true\n"
        "200,V002,-5,0,false\n", encoding="utf-8")
    moves, checksum = load_mobility(path)
    sim = DynamicPlatoonSimulator(
        Config(rounds=1, mobility_trace_path=str(path)), "adaptive")
    result = sim.run()
    assert result["mobility_trace_sha256"] == checksum
    assert sim.vehicles["V001"].speed_mps == 7
    assert not sim.vehicles["V002"].active
    assert len(moves) == 3


def test_external_trace_has_no_silent_random_network_fallback(tmp_path):
    path = tmp_path / "trace.csv"
    path.write_text("time_ms,src,dst,loss_probability,rate_mbps,propagation_ms\n"
                    "0,V001,V002,0,2,1\n")
    cfg = Config(rounds=1, radio_model="trace", network_trace_path=str(path))
    with pytest.raises(ValueError, match="missing network sample"):
        DynamicPlatoonSimulator(cfg, "adaptive").run()


def test_stage7_matrix_csv_json_and_hashes(tmp_path):
    cfg = Config(rounds=1, evidence_transport="raw", radio_model="csma_approx")
    rows, runs, packets = run_stage7_matrix(
        cfg, seeds=(1, 2), modes=("raw", "broadcast_zlib_nack"),
        packets=True, baselines=False)
    assert len(rows) == 2*2*2
    files = export_stage7(tmp_path, cfg=cfg, rows=rows, runs=runs, packets=packets,
                          parameters={"test": True})
    assert len(files) == 6
    assert all(Path(filename).exists() for filename in files.values())
    manifest = json.loads((tmp_path/"stage7_manifest.json").read_text())
    assert manifest["run_count"] == 8
    assert manifest["model_classification"] == "CSMA_APPROXIMATION"
    assert "stage7_summary.csv" in manifest["output_sha256"]


def test_stage7_sweep_recovery_parameters_and_fair_security():
    cfg = Config(rounds=1, radio_model="csma_approx")
    rows, *_ = run_stage7_matrix(
        cfg, seeds=(1,), modes=("raw", "broadcast_zlib_nack"),
        axis="recovery_chunk_bytes", values=("128", "900"), baselines=False)
    assert len(rows) == 8
    assert {r["sweep_value"] for r in rows} == {"128", "900"}
    assert all(r["fault_budget"] == 1 for r in rows)
    assert all(r["pending_events"] == 0 for r in rows)
    with pytest.raises(ValueError):
        override(cfg, "recovery_chunk_bytes", "200.5")


def test_stage7_cli_smoke_and_codec_calibration(tmp_path):
    root = Path(__file__).resolve().parents[1]
    cmd = [sys.executable, str(root/"run_stage7.py"),
           "--experiment", "benchmark", "--rounds", "1", "--seeds", "1",
           "--modes", "broadcast_zlib_nack", "--out-dir", str(tmp_path/"study")]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True)
    assert json.loads(out.stdout)["run_count"] == 4
    cmd = [sys.executable, str(root/"run_stage7.py"),
           "--experiment", "calibrate", "--iterations", "5",
           "--rounds", "1", "--out-dir", str(tmp_path/"calib")]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True)
    item = json.loads(out.stdout)["calibration"]
    assert item["compress"]["median_us_per_input_kb"] > 0
    assert item["decompress"]["median_us_per_input_kb"] > 0


def test_ns3_like_approximation_not_official_ns3_execution():
    cfg = Config(rounds=1, radio_model="csma_approx",
                 loss_model="gilbert_elliott")
    sim = DynamicPlatoonSimulator(cfg, "fixed")
    output = sim.run()
    assert output["radio_model"] == "csma_approx"
    assert output["loss_model"] == "gilbert_elliott"
    assert output["network_trace_sha256"] is None
    assert output["phy_tx_bytes"] > output["tx_bytes"]


@pytest.mark.parametrize("bad", [
    {"recovery_chunk_bytes": 20}, {"recovery_nack_rounds": -1},
    {"recovery_retry_ms": -1}, {"compression_us_per_kb": float("nan")},
    {"radio_model": "magic"}, {"loss_model": "unknown"},
    {"radio_model": "trace"}, {"ge_good_to_bad": 1.1},
])
def test_stage7_bad_config_rejected(bad):
    with pytest.raises(ValueError):
        Config(**bad)


def test_normalized_ns3_linkstats_conversion(tmp_path):
    root = Path(__file__).resolve().parents[1]
    source = tmp_path/"sample.csv"
    out = tmp_path/"profile.csv"
    source.write_text(
        "time_ms,src,dst,tx_count,rx_count,rate_mbps,propagation_ms\n"
        "0,*,*,100,80,6,0.5\n"
        "100,*,*,100,100,12,0.25\n", encoding="utf-8")
    call = [sys.executable, str(root/"tools/ns3_linkstats_to_stage7.py"),
            "--input", str(source), "--output", str(out)]
    subprocess.run(call, check=True, capture_output=True, text=True)
    profile = NetworkTrace(out)
    assert profile.at("V001", "V002", 50).loss_probability == pytest.approx(.2)
    assert profile.at("V001", "V002", 150).rate_mbps == 12


def test_sumo_fcd_converter_writes_trajectory(tmp_path):
    root = Path(__file__).resolve().parents[1]
    source = tmp_path/"fcd.xml"
    out = tmp_path/"mobility.csv"
    source.write_text('''<?xml version="1.0"?>
<fcd-export><timestep time="0"><vehicle id="car0" x="12" speed="20"/>
<vehicle id="car1" x="8" speed="22"/></timestep>
<timestep time="0.5"><vehicle id="car0" x="22" speed="20"/></timestep></fcd-export>''')
    subprocess.run([sys.executable, str(root/"tools/sumo_fcd_to_stage7.py"),
                    "--input", str(source), "--output", str(out)],
                   check=True, capture_output=True, text=True)
    mobility, checksum = load_mobility(out)
    assert len(mobility) == 4
    assert mobility[-1].vehicle_id == "V002"
    assert not mobility[-1].active
    assert mobility[0].x_m == 12
    assert checksum
