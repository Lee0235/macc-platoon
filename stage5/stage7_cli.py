"""Backward-compatible entrypoint for Stage 7 CLI."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from macc_platoon.stage5.stage7_cli import *  # noqa: F401,F403
