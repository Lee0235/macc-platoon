"""Stage 8: verifiable protocol trace -> SUMO FCD -> native ns-3 adapter.

This package was authored against a v0.5.0 baseline that did not yet contain
Stage 7, so its own README and validation report are written from that
standpoint. In THIS repository Stage 7 v0.6.0 is already present and Stage 8
sits on top of it (version 0.6.0+stage8bridge), so any "Stage 7 not merged"
statement found in the upstream Stage 8 documents describes the authoring
environment, not this tree.

What Stage 8 does and does not claim:

- It replays authentic signed MACC-Platoon application messages (exported from
  the Stage 6/7 simulator) over SUMO-derived trajectories in a native ns-3
  802.11p program.
- It does NOT claim that packet trace replay equals an online coupled
  consensus implementation: ns-3 delivery outcomes are never fed back into the
  Python voting state, so a received ``report`` message does not mean the round
  reached consensus under those radio conditions.
- The native C++ has not been compiled or executed inside ns-3 here; no
  wireless result (PDR, latency, airtime, MAC retry) exists in this tree.
"""
__version__ = "0.6.7+stage983evidence"
__all__ = ['fcd', 'workload', 'results', 'cli']
