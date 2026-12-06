"""Compatibility import; use macc_platoon.stage5.scenarios going forward."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from macc_platoon.stage5.scenarios import *  # noqa: F401,F403
