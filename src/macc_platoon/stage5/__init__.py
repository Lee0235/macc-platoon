"""Installable Stage 5 dynamic simulation package, using shared Stage 4 core."""
__version__ = "0.6.7+stage983evidence"
from .core import Config, MobilityChange
from .protocol import DynamicPlatoonSimulator
__all__ = ["Config", "MobilityChange", "DynamicPlatoonSimulator"]
