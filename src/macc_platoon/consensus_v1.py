"""Consensus v1 coordinator: proposal lock, signed votes, and QC validation.

The coordinator implements one fixed-membership, one-round quorum certificate.
It is not a complete multi-view BFT protocol and makes no asynchronous liveness
claim. See docs/CONSENSUS_V1.md for the precise safety boundary.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .consensus import (
    VoteLock,
    cast_vote as _cast_vote,
    issue_certificate as _issue_certificate,
    validate_candidate,
    verify_certificate as _verify_certificate,
    verify_vote,
)
from .crypto import DemoKeyStore, PublicDirectory
from .models import Candidate, CommitteeConfig, QuorumCertificate, Vote


@dataclass
class ConsensusV1:
    config: CommitteeConfig
    roster: tuple[str, ...]
    keys: DemoKeyStore
    directory: PublicDirectory
    min_coverage: float = 0.70
    candidate: Candidate | None = None
    votes: dict[str, Vote] = field(default_factory=dict)
    vote_lock: VoteLock = field(default_factory=VoteLock)
    rejected_votes: int = 0

    def __post_init__(self) -> None:
        if not set(self.config.members).issubset(self.roster):
            raise ValueError("Committee must be a subset of the authenticated roster")
        if len(self.roster) != len(set(self.roster)):
            raise ValueError("Roster must contain unique members")
        if not 0.0 < self.min_coverage <= 1.0:
            raise ValueError("min_coverage must be in (0, 1]")

    @property
    def report_id(self) -> str | None:
        return self.candidate.report.id() if self.candidate else None

    @property
    def quorum_reached(self) -> bool:
        return self.candidate is not None and len(self.votes) >= self.config.quorum

    def propose(self, candidate: Candidate) -> bool:
        """Accept one validated candidate; do not switch to a conflicting digest."""
        if not validate_candidate(
            candidate, self.config, self.directory, self.roster, self.min_coverage
        ):
            return False
        if self.candidate is not None:
            # Even a second valid report for the same round is not substituted.
            return candidate == self.candidate
        self.candidate = candidate
        return True

    def cast_vote(self, voter_id: str, candidate: Candidate | None = None) -> Vote | None:
        """Validate the locked proposal locally, then create a signed approval."""
        selected = candidate or self.candidate
        if selected is None or self.candidate is None or selected != self.candidate:
            return None
        return _cast_vote(
            voter_id=voter_id,
            candidate=selected,
            config=self.config,
            keys=self.keys,
            directory=self.directory,
            roster=self.roster,
            min_coverage=self.min_coverage,
            vote_lock=self.vote_lock,
        )

    def receive_vote(self, vote: Vote) -> bool:
        """Accept at most one valid vote per member for the locked report."""
        if self.candidate is None:
            self.rejected_votes += 1
            return False
        if not isinstance(vote, Vote) or not isinstance(vote.voter_id, str):
            self.rejected_votes += 1
            return False
        if vote.voter_id in self.votes:
            self.rejected_votes += 1
            return False
        if not verify_vote(vote, self.config, self.candidate.report.id(), self.directory):
            self.rejected_votes += 1
            return False
        self.votes[vote.voter_id] = vote
        return True

    def build_certificate(self) -> QuorumCertificate | None:
        if self.candidate is None:
            return None
        return _issue_certificate(
            list(self.votes.values()),
            self.config,
            self.candidate.report.id(),
            self.directory,
        )

    def verify_certificate(
        self, certificate: QuorumCertificate, expected_report_id: str | None = None
    ) -> bool:
        report_id = expected_report_id or self.report_id
        if report_id is None:
            return False
        return _verify_certificate(
            certificate, self.config, report_id, self.directory
        )
