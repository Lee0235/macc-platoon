"""Shared per-configuration quorum safety checks for Stage 4 and Stage 5.

This does NOT provide cross-epoch BFT reconfiguration or liveness guarantees.
"""
from __future__ import annotations
from typing import Callable, Iterable, Any


def quorum_size(committee_count: int, fault_budget: int) -> int:
    if (not isinstance(committee_count, int) or isinstance(committee_count, bool)
            or not isinstance(fault_budget, int) or isinstance(fault_budget, bool)
            or fault_budget < 0 or committee_count < 4
            or committee_count < 3 * fault_budget + 1):
        raise ValueError("committee must have >=4 and c >= 3f+1")
    return committee_count - fault_budget


def validate_signed_quorum(
    votes: Iterable[Any],
    allowed_members: Iterable[str],
    threshold: int,
    get_signer: Callable[[Any], str | None],
    validate_vote: Callable[[Any], bool],
) -> bool:
    """Validate ALL supplied entries, with unique authorized signers.

    Rejects a certificate containing malformed, duplicate or unauthorized votes
    even if the number of otherwise-valid votes reaches the threshold.
    """
    allowed = set(allowed_members)
    if threshold < 1 or threshold > len(allowed):
        return False
    try:
        seen: set[str] = set()
        for vote in votes:
            uid = get_signer(vote)
            if (not isinstance(uid, str) or uid not in allowed or uid in seen
                    or not validate_vote(vote)):
                return False
            seen.add(uid)
        return len(seen) >= threshold
    except (TypeError, ValueError, AttributeError, KeyError):
        return False
