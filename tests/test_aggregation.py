from dataclasses import replace
import pytest
from macc_platoon.aggregation import (AggregationError, build_report,
                                       merkle_root, validate_message)
from macc_platoon.crypto import DemoKeyStore, PublicDirectory
from macc_platoon.models import SignedMessage, VehicleMessage

def roster_fixture(n=5):
    keys, directory = DemoKeyStore(12), PublicDirectory()
    roster = tuple(f"v{i}" for i in range(n))
    out = []
    for idx, vid in enumerate(roster):
        keys.enroll(vid, directory)
        m = VehicleMessage(vid, "P1", 1, 1, 0, idx*8., 22.+idx,
                           0.0, "obstacle" if idx == n-1 else "normal", str(idx))
        out.append(SignedMessage(m, keys.sign(vid, "VEHICLE", m.payload())))
    return out, roster, directory, keys

def test_reports_keep_minority_event_and_roster_commitment():
    messages, roster, directory, _ = roster_fixture()
    report = build_report(messages, directory, roster, "P1", 1, 1)
    assert len(report.reporting_members) == 5
    assert len(report.event_records) == 1
    assert report.event_records[0]["event_type"] == "obstacle"
    assert report.merkle_root == merkle_root(reversed(messages))
    assert report.missing_members == ()

def test_wrong_signature_rejected_before_aggregate():
    messages, roster, directory, _ = roster_fixture()
    forged = replace(messages[0].message, speed_mps=99.)
    invalid = SignedMessage(forged, messages[0].signature)
    assert not validate_message(invalid, directory, "P1", 1, 1, roster)
    with pytest.raises(AggregationError, match="Invalid"):
        build_report([invalid] + messages[1:], directory, roster, "P1", 1, 1)

def test_duplicate_and_insufficient_coverage_rejected():
    messages, roster, directory, _ = roster_fixture()
    with pytest.raises(AggregationError, match="Duplicate"):
        build_report(messages + messages[:1], directory, roster, "P1", 1, 1)
    with pytest.raises(AggregationError, match="Insufficient"):
        build_report(messages[:2], directory, roster, "P1", 1, 1)

def test_replay_wrong_round_rejected():
    messages, roster, directory, _ = roster_fixture()
    assert not validate_message(messages[0], directory, "P1", 1, 2, roster)
