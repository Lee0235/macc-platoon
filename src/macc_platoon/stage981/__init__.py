"""Stage 9.8.1: channel calibration and leader-selection opportunity audit.

This stage changes no online decision rule. It adds (a) per-frame PHY/MAC
observability, (b) an offline counterfactual in which a fixed candidate is
forced to serve as leader, and (c) the analyses that decide whether the three
preconditions for an adaptive leader policy hold.
"""
__version__ = "0.6.7+stage983evidence"
