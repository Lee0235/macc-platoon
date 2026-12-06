"""Ed25519 demo-only authentication, intentionally *not* lattice group signatures.

Vehicle private keys are generated from reproducible test seed material; no
production key protection/anonymity/traceability is claimed. Verification
can use only the public directory, which is distributed separately from keys.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
from dataclasses import dataclass, field
from typing import Dict
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from .codec import canonical

def _envelope(domain: str, data: object) -> bytes:
    return b"MACC-v0.1/" + domain.encode("ascii") + b"\x00" + canonical(data)

@dataclass
class PublicDirectory:
    public_keys: Dict[str, bytes] = field(default_factory=dict)

    def verify(self, identity: str, domain: str, data: object, signature_b64: str) -> bool:
        key_bytes = self.public_keys.get(identity)
        if not key_bytes or not isinstance(signature_b64, str):
            return False
        try:
            signature = base64.b64decode(signature_b64, validate=True)
            Ed25519PublicKey.from_public_bytes(key_bytes).verify(
                signature, _envelope(domain, data)
            )
            return True
        except (ValueError, InvalidSignature, TypeError, binascii.Error):
            return False

@dataclass
class DemoKeyStore:
    seed: int = 2026
    _keys: Dict[str, Ed25519PrivateKey] = field(default_factory=dict)

    def enroll(self, identity: str, directory: PublicDirectory) -> None:
        if not identity or identity in self._keys or identity in directory.public_keys:
            raise ValueError(f"Invalid/duplicate identity: {identity!r}")
        # Reproducible **simulation-only** seed derivation, not deployment KDF.
        material = hashlib.sha256(f"MACC-DEMO|{self.seed}|{identity}".encode()).digest()
        key = Ed25519PrivateKey.from_private_bytes(material)
        self._keys[identity] = key
        directory.public_keys[identity] = key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )

    def sign(self, identity: str, domain: str, data: object) -> str:
        if identity not in self._keys:
            raise KeyError(identity)
        raw = self._keys[identity].sign(_envelope(domain, data))
        return base64.b64encode(raw).decode("ascii")
