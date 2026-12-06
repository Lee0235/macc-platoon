"""Independent native-feedback acceptance rules for Stage 9.8.2 audit.

A collector does not receive its own proposal over the radio: its signed,
locally frozen evidence and own vote count as an authenticated *local* result.
Other members must have genuinely received and independently verified the
proposal before transmitting the signed feedback. Callers provide events from
verified native TX/RX and signed-payload logs, not simulator global flags.
"""
from __future__ import annotations

EPS = 1e-6


def accepted_proposal(*, reporter: int, leader: int,
                      feedback_tx_s: float, proposal_tx_s: float | None,
                      local_vote_times: tuple[float, ...] = (),
                      verified_radio_proposal_times: tuple[float, ...] = ()) -> bool:
    if proposal_tx_s is None or proposal_tx_s > feedback_tx_s + EPS:
        return False
    if reporter == leader:
        return any(t <= feedback_tx_s + EPS for t in local_vote_times)
    return any(proposal_tx_s <= t + EPS and t <= feedback_tx_s + EPS
               for t in verified_radio_proposal_times)


def probe_feature(heard:int,*,scheduled_other_nodes:int=19) -> dict[str,float]:
    """Match the Stage982 online denominator; attempted probes are NOT visible globally."""
    if scheduled_other_nodes != 19 or not 0<=heard<=19:
        raise ValueError('fixed eligible scheduled probe slots = 19')
    return dict(scheduled_ratio=heard/19.,
                beta_smoothed=(heard+1.)/21.)
