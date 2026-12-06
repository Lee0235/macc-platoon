"""Lossless proposal carriage with explicitly modeled radio semantics.

Every voter reconstructs the full signed evidence set before casting a vote.
The transport choices NEVER replace signature verification with a digest-only
check; a compressed payload is bytes, not a new authentication mechanism.
"""
from __future__ import annotations

import json
import zlib
from typing import Any

from .core import canonical

STAGE6_MODES = ("raw", "unicast_zlib", "unicast_zlib_self", "broadcast_raw", "broadcast_zlib")
RECOVERY_MODES = ("broadcast_zlib_nack", "broadcast_zlib_fallback")
MODES = STAGE6_MODES + RECOVERY_MODES
MAGIC = b"MACC6Z1\0"
MAX_DECOMPRESSED = 16 * 1024 * 1024


class EvidenceTransportError(ValueError):
    pass


def encode(proposal: dict, mode: str) -> dict | bytes:
    if mode not in MODES:
        raise EvidenceTransportError("unknown proposal transport")
    if mode in ("raw", "broadcast_raw"):
        return proposal
    return MAGIC + zlib.compress(canonical(proposal), level=6)


def decode(wire: Any, mode: str, *, max_bytes: int = MAX_DECOMPRESSED) -> dict:
    if mode not in MODES:
        raise EvidenceTransportError("unknown proposal transport")
    if mode in ("raw", "broadcast_raw"):
        if not isinstance(wire, dict):
            raise EvidenceTransportError("raw proposal must be structured")
        return wire
    if not isinstance(wire, bytes) or not wire.startswith(MAGIC):
        raise EvidenceTransportError("invalid compressed proposal header")
    if len(wire) < len(MAGIC) + 3 or len(wire) > MAX_DECOMPRESSED:
        raise EvidenceTransportError("compressed payload outside limits")
    try:
        stream = zlib.decompressobj()
        blob = stream.decompress(wire[len(MAGIC):], max_bytes + 1)
        if (len(blob) > max_bytes or stream.unconsumed_tail or not stream.eof
                or stream.unused_data):
            raise EvidenceTransportError("oversized or trailing compressed data")
        obj = json.loads(blob)
        if not isinstance(obj, dict) or canonical(obj) != blob:
            raise EvidenceTransportError("noncanonical or malformed proposal")
        return obj
    except (zlib.error, ValueError, UnicodeDecodeError, TypeError) as exc:
        raise EvidenceTransportError("compressed proposal could not be decoded") from exc


def for_recipient(proposal: dict, recipient: str, mode: str) -> dict:
    """Exclude a signer's own state only when the recipient has its signed original.

    The proposal contains a declaration of which identity must be restored.
    The vote path rejects missing/misbound cache entries, then verifies every
    signature and recomputes the report, same as the raw mode.
    """
    if mode != "unicast_zlib_self":
        return proposal
    # A packet may have been lost on upload; in that case the report does
    # not commit to this signer's evidence and no cache entry can be omitted.
    if not any(x["body"]["vehicle"] == recipient for x in proposal["evidence"]):
        return proposal
    reduced = dict(proposal)
    reduced["local_evidence_vehicle"] = recipient
    reduced["evidence"] = [x for x in proposal["evidence"]
                           if x["body"]["vehicle"] != recipient]
    return reduced


def restore(proposal: dict, recipient: str, local_signed: dict | None) -> dict:
    """Reconstitute complete signed evidence before authenticity/semantic checks."""
    if not isinstance(proposal, dict):
        raise EvidenceTransportError("bad proposal")
    reduced = proposal.get("local_evidence_vehicle")
    if reduced is None:
        return proposal
    if reduced != recipient or not isinstance(local_signed, dict):
        raise EvidenceTransportError("missing or incorrect local identity")
    body = local_signed.get("body", {})
    if not isinstance(body, dict) or body.get("vehicle") != recipient:
        raise EvidenceTransportError("incorrect local signed state")
    items = proposal.get("evidence")
    if not isinstance(items, list) or any(not isinstance(i, dict) for i in items):
        raise EvidenceTransportError("malformed evidence sequence")
    if any(i.get("body", {}).get("vehicle") == recipient for i in items):
        raise EvidenceTransportError("duplicate self evidence")
    rebuilt = dict(proposal)
    rebuilt.pop("local_evidence_vehicle")
    rebuilt["evidence"] = sorted([*items, local_signed],
                                 key=lambda i: i["body"]["vehicle"])
    return rebuilt
