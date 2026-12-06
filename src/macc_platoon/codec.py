"""Canonical bytes, domain separated digests, and packet sizes.

Only the JSON encoding defined here contributes to application-level byte counts.
The simulator deliberately excludes Ethernet/802.11p/NR sidelink/MAC/PHY headers.
"""
from __future__ import annotations
import hashlib
import json
import math
from dataclasses import asdict, is_dataclass
from typing import Any

def _ordinary(obj: Any) -> Any:
    if is_dataclass(obj) and not isinstance(obj, type):
        return asdict(obj)
    if isinstance(obj, tuple):
        return list(obj)
    return obj

def canonical(obj: Any) -> bytes:
    # reject NaN, Infinity; never sign Python repr() or stringify arbitrary objects
    return json.dumps(_ordinary(obj), sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")

def digest(obj: Any, domain: str) -> str:
    return hashlib.sha256(domain.encode("ascii") + b"\x00" + canonical(obj)).hexdigest()

def wire_size(obj: Any) -> int:
    return len(canonical(obj))

def finite(*values: float) -> bool:
    return all(isinstance(v, (int, float)) and math.isfinite(v) for v in values)
