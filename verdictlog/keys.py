"""Signing keys with IDs and rotation.

Keys are Ed25519, stored as PKCS#8 PEM files named "<generation>-<key_id>.pem"
in one directory. The key ID is the first 16 hex characters of SHA-256 over
the raw public key. The highest generation signs; older keys stay published
so records they signed keep verifying.
(Swap this class for a KMS/HSM-backed one in production deployments.)
"""
from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

_NAME = re.compile(r"^(\d{4,})-([0-9a-f]{16})\.pem$")


def key_id_for(public_raw: bytes) -> str:
    return hashlib.sha256(public_raw).hexdigest()[:16]


def verify(public_key_hex: str, message: bytes, signature_hex: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex)).verify(bytes.fromhex(signature_hex), message)
        return True
    except (InvalidSignature, ValueError):
        return False


@dataclass
class _Key:
    key_id: str
    generation: int
    private: Ed25519PrivateKey
    public_hex: str


class KeyRing:
    def __init__(self, directory: str | Path):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name == "posix":
            os.chmod(self.dir, 0o700)   # private keys: owner only
        self._keys: dict[str, _Key] = {}
        self._load()
        if not self._keys:
            self.rotate()

    def _load(self):
        self._keys.clear()
        for p in self.dir.glob("*.pem"):
            m = _NAME.match(p.name)
            if not m:
                continue
            priv = serialization.load_pem_private_key(p.read_bytes(), password=None)
            if not isinstance(priv, Ed25519PrivateKey):
                raise ValueError(f"{p} is not an Ed25519 key")
            raw = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            kid = key_id_for(raw)
            if kid != m.group(2):
                raise ValueError(f"{p}: file name does not match its key")
            self._keys[kid] = _Key(kid, int(m.group(1)), priv, raw.hex())

    def rotate(self) -> str:
        """Create a new signing key; it becomes active. Returns its key ID."""
        priv = Ed25519PrivateKey.generate()
        raw = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        kid = key_id_for(raw)
        gen = max((k.generation for k in self._keys.values()), default=0) + 1
        pem = priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption())
        # Created owner-read/write only (0600), and never over an existing file.
        fd = os.open(self.dir / f"{gen:04d}-{kid}.pem", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
        self._load()
        return kid

    @property
    def active(self) -> _Key:
        return max(self._keys.values(), key=lambda k: k.generation)

    def sign(self, message: bytes) -> tuple[str, str]:
        k = self.active
        return k.key_id, k.private.sign(message).hex()

    def public_keys(self) -> list[dict]:
        act = self.active.key_id
        return [{"key_id": k.key_id, "algorithm": "Ed25519", "public_key": k.public_hex, "active": k.key_id == act}
                for k in sorted(self._keys.values(), key=lambda k: k.generation)]

    def public_hex(self, key_id: str) -> str | None:
        k = self._keys.get(key_id)
        return k.public_hex if k else None
