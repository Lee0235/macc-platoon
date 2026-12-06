from dataclasses import replace
from macc_platoon.consensus import cast_vote, issue_certificate
from macc_platoon.forwarding import RSU, make_forward_packet
from macc_platoon.crypto import DemoKeyStore, PublicDirectory
from macc_platoon.models import (Candidate, CommitteeConfig,
                                  SignedMessage, VehicleMessage)
from macc_platoon.aggregation import build_report

def build_case():
    keys, directory = DemoKeyStore(99), PublicDirectory()
    roster = tuple(f"v{i}" for i in range(7))
    evidence = []
    for i, vid in enumerate(roster):
        keys.enroll(vid, directory)
        m = VehicleMessage(vid, "P", 3, 4, 0, float(i), 12., 0., "normal", str(i))
        evidence.append(SignedMessage(m, keys.sign(vid, "VEHICLE", m.payload())))
    cfg = CommitteeConfig("P", 3, 4, roster, 2, "v0", "v0", "v1")
    report = build_report(evidence, directory, roster, "P", 3, 4)
    candidate = Candidate(report, cfg.id(), tuple(evidence))
    votes = [cast_vote(v, candidate, cfg, keys, directory, roster, .7)
             for v in cfg.members[:5]]
    cert = issue_certificate(votes, cfg, report.id(), directory)
    rsu = RSU(directory, roster)
    rsu.provision(cfg)
    return keys, directory, cfg, report, cert, rsu

def test_rsu_accepts_signed_quorum_and_idempotent_backup():
    keys, directory, cfg, report, cert, rsu = build_case()
    packet = make_forward_packet(report, cfg, cert, "v0", keys)
    assert rsu.receive_forward(packet).reason == "accepted"
    duplicate = make_forward_packet(report, cfg, cert, "v1", keys)
    assert rsu.receive_forward(duplicate).reason == "duplicate_ignored"
    assert len(rsu.accepted_reports) == 1

def test_rsu_rejects_missing_qc_tampered_report_and_fake_deputy():
    keys, directory, cfg, report, cert, rsu = build_case()
    missing_qc = make_forward_packet(report, cfg, None, "v0", keys)
    assert not rsu.receive_forward(missing_qc).accepted
    genuine = make_forward_packet(report, cfg, cert, "v0", keys)
    forged = replace(genuine, report=replace(report, center_x_m=3333.))
    assert not rsu.receive_forward(forged).accepted
    altered = replace(genuine, forwarder_id="v2")
    assert not rsu.receive_forward(altered).accepted
    assert not rsu.accepted_reports

def test_rsu_rejects_not_provisioned_committee():
    keys, directory, cfg, report, cert, rsu = build_case()
    rsu.known_configs.clear()
    pkt = make_forward_packet(report, cfg, cert, "v0", keys)
    assert rsu.receive_forward(pkt).reason == "unknown_config"


def test_rsu_rejects_duplicate_reporting_members_in_aggregate():
    keys, directory, cfg, report, cert, rsu = build_case()
    rsu.require_certificate = False  # isolate report membership validation
    packet = make_forward_packet(report, cfg, None, "v0", keys)
    duplicated = replace(
        report,
        reporting_members=report.reporting_members + (report.reporting_members[0],)
    )
    unsigned = replace(packet, report=duplicated, signature="")
    tampered = replace(
        unsigned,
        signature=keys.sign("v0", "FORWARD", unsigned.payload())
    )
    ack = rsu.receive_forward(tampered)
    assert not ack.accepted
    assert ack.reason == "invalid_report_membership"
