from dataclasses import replace
from macc_platoon.aggregation import build_report
from macc_platoon.consensus import (VoteLock, cast_vote, issue_certificate,
                                     verify_certificate, validate_candidate)
from macc_platoon.crypto import DemoKeyStore, PublicDirectory
from macc_platoon.models import (Candidate, CommitteeConfig, QuorumCertificate,
                                  SignedMessage, VehicleMessage)

def build_case():
    keys, directory = DemoKeyStore(77), PublicDirectory()
    roster = tuple(f"v{i}" for i in range(7))
    evidence = []
    for idx, vid in enumerate(roster):
        keys.enroll(vid, directory)
        msg = VehicleMessage(vid, "P", 5, 2, 11, float(idx), 20., 0., "normal", str(idx))
        evidence.append(SignedMessage(msg, keys.sign(vid, "VEHICLE", msg.payload())))
    cfg = CommitteeConfig("P", 5, 2, roster, 2, "v0", "v0", "v1")
    report = build_report(evidence, directory, roster, "P", 5, 2)
    candidate = Candidate(report, cfg.id(), tuple(evidence))
    return keys, directory, cfg, candidate, roster

def vote_set(keys, directory, cfg, candidate, roster):
    return [cast_vote(v, candidate, cfg, keys, directory, roster, .7)
            for v in cfg.members]

def test_quorum_requires_five_of_seven_and_real_signatures():
    keys, directory, cfg, candidate, roster = build_case()
    votes = vote_set(keys, directory, cfg, candidate, roster)
    assert all(v is not None for v in votes)
    assert cfg.quorum == 5
    assert issue_certificate(votes[:4], cfg, candidate.report.id(), directory) is None
    cert = issue_certificate(votes[:5], cfg, candidate.report.id(), directory)
    assert cert is not None
    assert verify_certificate(cert, cfg, candidate.report.id(), directory)

def test_duplicate_votes_not_double_counted():
    keys, directory, cfg, candidate, roster = build_case()
    votes = vote_set(keys, directory, cfg, candidate, roster)
    assert issue_certificate(votes[:4] + votes[:1], cfg,
                             candidate.report.id(), directory) is None
    valid = issue_certificate(votes[:5], cfg, candidate.report.id(), directory)
    forged = QuorumCertificate(cfg.id(), candidate.report.id(),
                               (valid.votes[0],)*5)
    assert not verify_certificate(forged, cfg, candidate.report.id(), directory)

def test_tamper_payload_or_vote_invalidates_certificate():
    keys, directory, cfg, candidate, roster = build_case()
    votes = vote_set(keys, directory, cfg, candidate, roster)
    valid = issue_certificate(votes[:5], cfg, candidate.report.id(), directory)
    assert valid is not None
    assert not verify_certificate(valid, cfg, "0"*64, directory)
    altered = replace(votes[0], decision="REJECT")
    forged = QuorumCertificate(cfg.id(), candidate.report.id(),
                               (altered,) + valid.votes[1:])
    assert not verify_certificate(forged, cfg, candidate.report.id(), directory)

def test_members_validate_evidence_not_just_merkle_root():
    keys, directory, cfg, candidate, roster = build_case()
    assert validate_candidate(candidate, cfg, directory, roster, .7)
    false_report = replace(candidate.report, avg_speed_mps=555.0)
    assert not validate_candidate(replace(candidate, report=false_report),
                                  cfg, directory, roster, .7)
    malicious_msg = replace(candidate.evidence[0].message, x_m=9999.)
    malicious_evidence = (SignedMessage(
        malicious_msg, candidate.evidence[0].signature),) + candidate.evidence[1:]
    assert not validate_candidate(replace(candidate, evidence=malicious_evidence),
                                  cfg, directory, roster, .7)

def test_voter_does_not_approve_conflicting_report_in_one_round():
    keys, directory, cfg, candidate, roster = build_case()
    guard = VoteLock()
    first = cast_vote("v0", candidate, cfg, keys, directory, roster, .7, guard)
    assert first is not None
    # Different report cannot be approved under same (platoon, epoch, round).
    alt = replace(candidate, report=replace(candidate.report, avg_speed_mps=23.))
    # Candidate evidence validation rejects the altered report.
    assert cast_vote("v0", alt, cfg, keys, directory, roster, .7, guard) is None
    assert not guard.permits("v0", cfg, "ab" * 32)
    assert guard.permits("v0", cfg, candidate.report.id())
