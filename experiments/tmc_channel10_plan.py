"""Freeze a 10-point channel-sweep plan without editing the hashed driver.

The experiment driver ``tmc_supplement.py`` is part of ``frozen_sources()``;
editing it would invalidate every previously frozen plan. This entry point
overrides only the in-memory channel grid and delegates plan construction to
the unchanged driver, so both old and new plans remain verifiable.
"""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import tmc_supplement as v1

POINTS = [2.45, 2.50, 2.55, 2.60, 2.65, 2.70, 2.75, 2.80, 2.85, 2.90]


def main():
    repo = HERE.parent
    mobility = repo / "examples" / "sumo_1.27.0_20vehicles_mobility.csv"
    v1.AXES["channel"]["exponent"] = POINTS
    v1.main([
        "plan",
        "--mobility", str(mobility),
        "--starts", "25.8",
        "--groups", "channel",
        "--seeds", "1",
        "--out", str(repo / "results" / "tmc_channel_full10"),
    ])


if __name__ == "__main__":
    main()
