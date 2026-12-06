"""SUMO-sourced Stage9 closed-loop ns-3 802.11p honest-case evaluation."""
from .bundle import create_bundle
__all__ = ['create_bundle']

# Stage 9 ships as an additive module on top of the v0.6.0 Stage 8 bridge; it
# does not bump the project version (see README_STAGE9_CN.md), so the module
# reports the same distribution version it is installed alongside.
__version__ = "0.6.7+stage983evidence"
