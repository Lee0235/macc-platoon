"""Standalone, comparable protocol baselines used by the MACC-Platoon simulator."""
from .direct import DirectReportingBaseline
from .aggregation import LeaderAggregationBaseline

__all__ = ["DirectReportingBaseline", "LeaderAggregationBaseline"]
