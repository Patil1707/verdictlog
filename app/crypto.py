"""Hashing, signing and chain verification.

Record format (what gets hashed): canonical JSON of
    {"v": 1, "agent": slug, "seq": n, "received_at": ISO-8601 UTC,
     "prev_hash": hex, "decision": {...}}
Canonical JSON = sorted keys, no whitespace, UTF-8. Numbers inside "decision"
are stored as decimal strings so every language hashes the same bytes.
The record hash is SHA-256 of that text; the server signs the 32 hash bytes
with Ed25519. sdk/verify.py re-implements this independently.
"""
from __future__ import annotations

import hashlib
import json
import secrets
from datetime import datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

GENESIS_HASH = "0" * 64


def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def record_hash(record: dict) -> str:
    return sha256_hex(canonical_json(record))


def iso_utc(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def new_api_key() -> str:
    return "al_" + secrets.token_urlsafe(32)


def hash_api_key(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


class Signer:
    def __init__(self, private_key: Ed25519PrivateKey):
        self._key = private_key

    @classmethod
    def load_or_create(cls, path: str | Path) -> "Signer":
        p = Path(path)
        if p.exists():
            key = serialization.load_pem_private_key(p.read_bytes(), password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise ValueError(f"{p} is not an Ed25519 private key")
            return cls(key)
        p.parent.mkdir(parents=True, exist_ok=True)
        key = Ed25519PrivateKey.generate()
        p.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        return cls(key)

    @property
    def public_key_hex(self) -> str:
        return self._key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ).hex()

    def sign(self, hash_hex: str) -> str:
        return self._key.sign(bytes.fromhex(hash_hex)).hex()


def verify_signature(public_key_hex: str, hash_hex: str, signature_hex: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex)).verify(
            bytes.fromhex(signature_hex), bytes.fromhex(hash_hex)
        )
        return True
    except (InvalidSignature, ValueError):
        return False


def verify_chain(records: list[dict], public_key_hex: str) -> tuple[bool, int, str | None]:
    """Check seq order, prev_hash links, hashes and signatures.

    records: [{"record": {...}, "hash": hex, "signature": hex}, ...] in seq order.
    Returns (ok, number_of_records_verified, error_message).
    """
    prev = GENESIS_HASH
    for i, item in enumerate(records, start=1):
        rec = item["record"]
        if rec.get("seq") != i:
            return False, i - 1, f"record {i}: expected seq {i}, found {rec.get('seq')}"
        if rec.get("prev_hash") != prev:
            return False, i - 1, f"record {i}: prev_hash does not match record {i - 1}"
        h = record_hash(rec)
        if h != item["hash"]:
            return False, i - 1, f"record {i}: content does not match its hash"
        if not verify_signature(public_key_hex, h, item["signature"]):
            return False, i - 1, f"record {i}: signature is not valid"
        prev = h
    return True, len(records), None
