"""Canonical JSON and hashing.

Canonical form: UTF-8 JSON, object keys sorted, no insignificant whitespace,
no floating-point numbers (amounts and scores travel as decimal strings).
Without floats this is a strict subset of RFC 8785 (JCS), so any JCS
library produces the same bytes.
"""
from __future__ import annotations

import hashlib
import json


class CanonicalError(ValueError):
    pass


def _check(obj, path="$"):
    if isinstance(obj, float):
        raise CanonicalError(f"{path}: floats are not allowed; send numbers as decimal strings")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise CanonicalError(f"{path}: object keys must be strings")
            _check(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _check(v, f"{path}[{i}]")


def canonical_bytes(obj) -> bytes:
    _check(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
