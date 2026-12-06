"""Backward-compatible import for Stage 7 experiment functions."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from macc_platoon.stage5.stage7_experiments import *  # noqa: F401,F403
