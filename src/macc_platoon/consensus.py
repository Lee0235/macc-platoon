"""One-round fixed-membership certified collaborative validation.

A quorum certificate certifies committee approvals of a report digest. This
MVP does NOT implement multi-view BFT consensus, dynamic reconfiguration,
formal liveness or truthfulness of sensor readings.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from .aggregation import AggregationError, build_report
from .crypto import DemoKeyStore, PublicDirectory
from .models import Candidate, CommitteeConfig, QuorumCertificate, Report, Vote
from .quorum_policy import validate_signed_quorum

@dataclass
class VoteLock:
    """Local honest-voter rule: at most one approved digest per epoch/round."""
    approvals: dict[tuple[str, str, int, int], str] = field(default_factory=dict)

    def permits(self, voter_id: str, config: CommitteeConfig,
                report_id: str) -> bool:
        key = (voter_id, config.platoon_id, config.epoch, config.round_id)
        prior = self.approvals.get(key)
        if prior is not None and prior != report_id:
            return False
        self.approvals[key] = report_id
        return True


def validate_candidate(candidate: Candidate, config: CommitteeConfig,
                       directory: PublicDirectory,
                       roster: tuple[str, ...], min_coverage: float) -> bool:
    if (not isinstance(candidate, Candidate)
            or not isinstance(config, CommitteeConfig)
            or not isinstance(candidate.report, Report)
            or not isinstance(candidate.evidence, tuple)):
        return False
    if (candidate.config_id != config.id()
            or candidate.report.platoon_id != config.platoon_id
            or candidate.report.epoch != config.epoch
            or candidate.report.round_id != config.round_id):
        return False
    try:
        recomputed = build_report(
            candidate.evidence, directory, roster, config.platoon_id,
            config.epoch, config.round_id, min_coverage
        )
    except (AggregationError, TypeError, ValueError, AttributeError):
        return False
    return recomputed == candidate.report

def cast_vote(voter_id: str, candidate: Candidate, config: CommitteeConfig,
              keys: DemoKeyStore, directory: PublicDirectory,
              roster: tuple[str, ...], min_coverage: float,
              vote_lock: VoteLock | None = None) -> Vote | None:
    if voter_id not in config.members:
        return None
    if not validate_candidate(candidate, config, directory, roster, min_coverage):
        return None
    if vote_lock is not None and not vote_lock.permits(
            voter_id, config, candidate.report.id()):
        return None
    vote_data = {
        "voter_id": voter_id, "config_id": config.id(),
        "report_id": candidate.report.id(), "platoon_id": config.platoon_id,
        "epoch": config.epoch, "round_id": config.round_id,
        "decision": "APPROVE"
    }
    signature = keys.sign(voter_id, "VOTE", vote_data)
    return Vote(**vote_data, signature=signature)

def verify_vote(vote: Vote, config: CommitteeConfig, report_id: str,
                directory: PublicDirectory) -> bool:
    if not isinstance(vote, Vote) or not isinstance(vote.voter_id, str):
        return False
    try:
        return (
            vote.voter_id in config.members
            and vote.config_id == config.id()
            and vote.report_id == report_id
            and vote.platoon_id == config.platoon_id
            and vote.epoch == config.epoch
            and vote.round_id == config.round_id
            and vote.decision == "APPROVE"
            and directory.verify(vote.voter_id, "VOTE", vote.payload(), vote.signature)
        )
    except (AttributeError, TypeError, ValueError):
        return False

def verify_certificate(cert: QuorumCertificate, config: CommitteeConfig,
                       report_id: str, directory: PublicDirectory) -> bool:
    if not isinstance(cert, QuorumCertificate):
        return False
    if (cert.config_id != config.id() or cert.report_id != report_id
            or not isinstance(cert.votes, tuple)
            or len(cert.votes) < config.quorum
            or len(cert.votes) > len(config.members)):
        return False
    return validate_signed_quorum(
        cert.votes, config.members, config.quorum,
        get_signer=lambda vote: vote.voter_id if isinstance(vote, Vote) else None,
        validate_vote=lambda vote: verify_vote(vote, config, report_id, directory),
    )

def issue_certificate(votes: list[Vote], config: CommitteeConfig,
                      report_id: str, directory: PublicDirectory
                      ) -> QuorumCertificate | None:
    # Always verify original signed votes; do not trust a claimed voter count.
    # Malformed entries are ignored rather than raising during certificate build.
    if not isinstance(votes, (list, tuple)):
        return None
    valid: dict[str, Vote] = {}
    for vote in votes:
        if not isinstance(vote, Vote) or not isinstance(vote.voter_id, str):
            continue
        if vote.voter_id in valid:
            continue
        if verify_vote(vote, config, report_id, directory):
            valid[vote.voter_id] = vote
    if len(valid) < config.quorum:
        return None
    chosen = tuple(valid[k] for k in sorted(valid)[:config.quorum])
    cert = QuorumCertificate(config.id(), report_id, chosen)
    assert verify_certificate(cert, config, report_id, directory)
    return cert
