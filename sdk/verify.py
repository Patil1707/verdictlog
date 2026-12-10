"""Independent verifier for Agent Ledger records. Does not import the server code.

Usage:
    python verify.py https://host/api/agents/<slug>/records [--public-key HEX]
    python verify.py --file records.json [--public-key HEX]

Checks, for every record: seq order, the link to the previous record's hash,
that the content matches its SHA-256 hash, and the Ed25519 signature.
Pin --public-key from a source you trust; otherwise the key served alongside
the records is used and the script warns you.

Requires: cryptography, and httpx for URLs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

GENESIS = "0" * 64


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def check(records: list[dict], public_key_hex: str) -> tuple[bool, int, str | None]:
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
    prev = GENESIS
    for i, item in enumerate(records, start=1):
        rec = item["record"]
        if rec.get("seq") != i:
            return False, i - 1, f"record {i}: expected seq {i}, found {rec.get('seq')}"
        if rec.get("prev_hash") != prev:
            return False, i - 1, f"record {i}: prev_hash does not match record {i - 1}"
        h = hashlib.sha256(canonical(rec).encode("utf-8")).hexdigest()
        if h != item["hash"]:
            return False, i - 1, f"record {i}: content does not match its hash"
        try:
            key.verify(bytes.fromhex(item["signature"]), bytes.fromhex(h))
        except (InvalidSignature, ValueError):
            return False, i - 1, f"record {i}: signature is not valid"
        prev = h
    return True, len(records), None


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("url", nargs="?", help="records URL")
    p.add_argument("--file", help="records JSON file instead of a URL")
    p.add_argument("--public-key", help="pinned Ed25519 public key (hex)")
    args = p.parse_args(argv)
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            data = json.load(fh)
    elif args.url:
        import httpx
        data = httpx.get(args.url, timeout=20).raise_for_status().json()
    else:
        p.error("give a URL or --file")

    key = args.public_key or data.get("public_key")
    if not args.public_key:
        print("warning: using the key served with the records; pin --public-key for a stronger check")
    ok, n, err = check(data["records"], key)
    if ok:
        last = data["records"][-1]["hash"] if data["records"] else GENESIS
        print(f"OK: {n} records verified for agent '{data.get('agent')}'. Chain head {last}")
        return 0
    print(f"FAILED after {n} good records: {err}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
