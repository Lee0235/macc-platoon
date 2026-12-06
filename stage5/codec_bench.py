"""Compatibility forwarder to the installed Stage 7 core."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from macc_platoon.stage5.codec_bench import *  # noqa
