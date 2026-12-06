from dataclasses import replace

from macc_platoon.aggregation import build_report
from macc_platoon.committee_selection import generate_static_profiles, select_committee
from macc_platoon.consensus_v1 import ConsensusV1
from macc_platoon.consensus import issue_certificate
from macc_platoon.crypto import DemoKeyStore, PublicDirectory
from macc_platoon.models import Candidate, QuorumCertificate, SignedMessage, VehicleMessage


def build_case(n=10, committee_size=7):
    keys, directory = DemoKeyStore(210), PublicDirectory()
    roster = tuple(f"v{i}" for i in range(n))
    evidence = []
    for idx, vehicle in enumerate(roster):
        keys.enroll(vehicle, directory)
        message = VehicleMessage(
            vehicle_id=vehicle, platoon_id="P", epoch=4, round_id=9,
            timestamp_ms=100, x_m=float(idx * 8), speed_mps=21.0 + idx / 10,
            acceleration_mps2=0.0, event_type="normal", nonce=f"n-{idx}"
        )
        evidence.append(SignedMessage(
            message, keys.sign(vehicle, "VEHICLE", message.payload())
        ))
    profiles = generate_static_profiles(roster, seed=22)
    selection = select_committee(
        roster, profiles, committee_size, seed=33,
        platoon_id="P", epoch=4, round_id=9
    )
    report = build_report(evidence, directory, roster, "P", 4, 9, .7)
    candidate = Candidate(report, selection.config.id(), tuple(evidence))
    engine = ConsensusV1(selection.config, roster, keys, directory, .7)
    return keys, directory, roster, selection, candidate, engine


def test_consensus_v1_propose_vote_quorum_certificate_roundtrip():
    keys, directory, roster, selection, candidate, engine = build_case()
    assert engine.propose(candidate)
    assert engine.propose(candidate)  # idempotent same proposal
    votes = [engine.cast_vote(member) for member in selection.config.members]
    assert all(vote is not None for vote in votes)
    for vote in votes[:4]:
        assert engine.receive_vote(vote)
    assert not engine.quorum_reached
    assert engine.build_certificate() is None
    assert engine.receive_vote(votes[4])
    assert engine.quorum_reached
    certificate = engine.build_certificate()
    assert certificate is not None
    assert len(certificate.votes) == selection.config.quorum == 5
    assert engine.verify_certificate(certificate)
    assert engine.verify_certificate(certificate, candidate.report.id())


def test_noncommittee_member_cannot_vote_and_wrong_proposal_is_rejected():
    keys, directory, roster, selection, candidate, engine = build_case()
    assert engine.propose(candidate)
    outsiders = set(roster) - set(selection.config.members)
    assert outsiders
    assert engine.cast_vote(sorted(outsiders)[0]) is None
    wrong_report = replace(candidate.report, avg_speed_mps=99.0)
    wrong_candidate = replace(candidate, report=wrong_report)
    assert not engine.propose(wrong_candidate)
    assert engine.cast_vote(selection.config.members[0], wrong_candidate) is None


def test_invalid_signature_duplicate_vote_and_wrong_certificate_are_rejected():
    keys, directory, roster, selection, candidate, engine = build_case()
    assert engine.propose(candidate)
    votes = [engine.cast_vote(member) for member in selection.config.members]
    assert all(vote is not None for vote in votes)
    assert not engine.receive_vote(replace(votes[0], signature="not-base64"))
    assert not engine.receive_vote(replace(votes[0], voter_id=["v0"]))
    assert engine.rejected_votes == 2
    assert issue_certificate([replace(votes[0], voter_id=["v0"])],
                             selection.config, candidate.report.id(), directory) is None
    assert engine.receive_vote(votes[0])
    assert not engine.receive_vote(votes[0])
    assert engine.rejected_votes == 3
    for vote in votes[1:5]:
        assert engine.receive_vote(vote)
    cert = engine.build_certificate()
    assert cert is not None
    assert engine.verify_certificate(cert)
    assert not engine.verify_certificate(cert, "0" * 64)
    assert not engine.verify_certificate(replace(cert, config_id="bad-config"))
    assert not engine.verify_certificate(replace(cert, report_id="bad-report"))
    duplicate_cert = QuorumCertificate(
        cert.config_id, cert.report_id, (cert.votes[0],) * len(cert.votes)
    )
    assert not engine.verify_certificate(duplicate_cert)


def test_conflicting_or_mismatched_round_vote_is_rejected():
    keys, directory, roster, selection, candidate, engine = build_case()
    assert engine.propose(candidate)
    valid_vote = engine.cast_vote(selection.config.members[0])
    assert valid_vote is not None
    wrong_report_vote = replace(valid_vote, report_id="f" * 64)
    assert not engine.receive_vote(wrong_report_vote)
    assert engine.receive_vote(valid_vote)
    assert not engine.receive_vote(replace(valid_vote, decision="REJECT"))


def test_certificate_with_fewer_than_quorum_votes_is_rejected():
    keys, directory, roster, selection, candidate, engine = build_case()
    assert engine.propose(candidate)
    votes = [engine.cast_vote(member) for member in selection.config.members[:4]]
    for vote in votes:
        assert engine.receive_vote(vote)
    short = QuorumCertificate(
        selection.config.id(), candidate.report.id(), tuple(votes)
    )
    assert not engine.verify_certificate(short)


def test_malformed_candidate_and_vote_entries_fail_closed():
    keys, directory, roster, selection, candidate, engine = build_case()
    assert not engine.propose(None)
    assert not engine.propose(object())
    assert issue_certificate([None, object()], selection.config,
                             candidate.report.id(), directory) is None
    assert not engine.verify_certificate(None)
