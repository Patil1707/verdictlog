"""Canonical JSON and hashing.

Canonical form: UTF-8 JSON, object keys sorted, no insignificant whitespace,
no floating-point numbers (amounts and scores travel as decimal strings)
and no integers beyond +/-(2**53 - 1). With those limits this is a strict
subset of RFC 8785 (JCS), so any JCS library produces the same bytes.
"""

from __future__ import annotations

import hashlib
import json


class CanonicalError(ValueError):
    pass


def _check_str(text: str, path: str) -> None:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise CanonicalError(f"{path}: text must be valid Unicode (no lone surrogates)") from None


def _check(obj, path="$"):
    if isinstance(obj, str):
        _check_str(obj, path)
    if isinstance(obj, float):
        raise CanonicalError(f"{path}: floats are not allowed; send numbers as decimal strings")
    if isinstance(obj, int) and not isinstance(obj, bool) and abs(obj) > 2**53 - 1:
        raise CanonicalError(
            f"{path}: integers beyond 2**53-1 are not allowed (RFC 8785); send a decimal string"
        )
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise CanonicalError(f"{path}: object keys must be strings")
            _check_str(k, path)
            _check(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _check(v, f"{path}[{i}]")


def canonical_bytes(obj) -> bytes:
    _check(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
