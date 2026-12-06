#!/usr/bin/env python3
"""Compatibility CLI for the installed macc-dynamic command."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))
from macc_platoon.stage5.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
