"""Independent Verdictlog verifier. Shares no code with the server.

Checks, using only public keys you pin:
  * every entry's hash, chain link and signature
  * checkpoint signatures, and that each checkpoint's Merkle root matches
    the records (RFC 6962 hashing)
  * inclusion proofs (one record is in a signed checkpoint)
  * consistency proofs (a later checkpoint extends an earlier one, append-only)
  * reviewer signatures: every signed decision.reviewed verifies against the
    key in it, and that key was enrolled for that reviewer earlier in the log

CLI:
    verdictlog verify --base http://host:8030 --stream prior-auth --api-key vl_... [--keys keys.json]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

GENESIS = "0" * 64


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sig_ok(pub_hex: str | None, msg: bytes, sig_hex: str) -> bool:
    if not pub_hex:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(bytes.fromhex(sig_hex), msg)
        return True
    except (InvalidSignature, ValueError):
        return False


# ---- RFC 6962 Merkle ----
def _leaf(entry_bytes: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + entry_bytes).digest()


def _node(a: bytes, b: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + a + b).digest()


def merkle_root(leaves: list[bytes]) -> bytes:
    if not leaves:
        return hashlib.sha256(b"").digest()
    level = list(leaves)
    # iterative form equivalent to RFC 6962 MTH: pair left-to-right, carry odd node up
    while len(level) > 1:
        nxt = [_node(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0]


def verify_inclusion(index: int, size: int, leaf: bytes, proof: list[bytes], root: bytes) -> bool:
    if not 0 <= index < size:
        return False
    fn, sn, r = index, size - 1, leaf
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = _node(p, r)
            while not fn & 1 and fn != 0:
                fn >>= 1; sn >>= 1
        else:
            r = _node(r, p)
        fn >>= 1; sn >>= 1
    return sn == 0 and r == root


def verify_consistency(m: int, n: int, old: bytes, new: bytes, proof: list[bytes]) -> bool:
    if m == n:
        return not proof and old == new
    if not 0 < m < n or not proof:
        return False
    if m & (m - 1) == 0:
        proof = [old] + proof
    fn, sn = m - 1, n - 1
    while fn & 1:
        fn >>= 1; sn >>= 1
    fr = sr = proof[0]
    for c in proof[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = _node(c, fr), _node(c, sr)
            while not fn & 1 and fn != 0:
                fn >>= 1; sn >>= 1
        else:
            sr = _node(sr, c)
        fn >>= 1; sn >>= 1
    return fr == old and sr == new and sn == 0


# ---- checks ----
def check_records(records: list[dict], keys: dict[str, str]) -> tuple[bool, int, str | None]:
    prev = GENESIS
    for i, item in enumerate(records, start=1):
        e = item["entry"]
        if e.get("seq") != i:
            return False, i - 1, f"record {i}: sequence gap"
        if e.get("prev_hash") != prev:
            return False, i - 1, f"record {i}: chain link broken"
        data = canonical(e)
        h = hashlib.sha256(data).hexdigest()
        if h != item["entry_hash"]:
            return False, i - 1, f"record {i}: content does not match its hash"
        if _leaf(data).hex() != item["leaf_hash"]:
            return False, i - 1, f"record {i}: leaf hash mismatch"
        if e.get("key_id") != item["key_id"] or not _sig_ok(keys.get(item["key_id"]), bytes.fromhex(h), item["signature"]):
            return False, i - 1, f"record {i}: signature invalid or unknown key"
        prev = h
    return True, len(records), None


REVIEW_DOMAIN = b"verdictlog.review/v1\n"


def check_review_signatures(records: list[dict]) -> tuple[bool, int, str | None]:
    """Check reviewer signatures on their own. Returns (ok, signed_reviews, error)."""
    enrolled: dict[str, set[str]] = {}
    signed = 0
    for item in records:
        e = item["entry"]
        ev = e.get("event", {})
        if ev.get("type") == "reviewer.enrolled":
            enrolled.setdefault(ev.get("subject"), set()).add(ev.get("attrs", {}).get("public_key"))
            continue
        att = ev.get("attestation")
        if not att:
            continue
        body = {k: v for k, v in ev.items() if k != "attestation"}
        if att.get("alg") != "ed25519" or not _sig_ok(att.get("key"), REVIEW_DOMAIN + canonical(body), att.get("sig", "")):
            return False, signed, f"record {e.get('seq')}: reviewer signature invalid"
        if att.get("key") not in enrolled.get(ev.get("actor", {}).get("id"), set()):
            return False, signed, f"record {e.get('seq')}: reviewer key was not enrolled for {ev['actor']['id']} before this review"
        signed += 1
    return True, signed, None


def check_checkpoint(cp: dict, keys: dict[str, str]) -> bool:
    body = cp["body"]
    return body.get("key_id") == cp["key_id"] and _sig_ok(
        keys.get(cp["key_id"]), hashlib.sha256(canonical(body)).digest(), cp["signature"])


def check_checkpoint_matches(cp: dict, records: list[dict]) -> bool:
    size = cp["body"]["tree_size"]
    if len(records) < size:
        return False
    root = merkle_root([bytes.fromhex(r["leaf_hash"]) for r in records[:size]])
    return root.hex() == cp["body"]["root_hash"] and records[size - 1]["entry_hash"] == cp["body"]["chain_head"]


def check_cosignature(cp: dict, cos: dict, witness_keys: dict[str, str]) -> bool:
    """A witness cosignature is valid for checkpoint `cp` if its key is pinned,
    its signature verifies, and it names exactly this checkpoint."""
    b = cp["body"]
    cb = cos["body"]
    origin = f'{b.get("log_origin", "")}/{b.get("org", "")}/{b.get("stream", "")}'
    return (cb.get("kind") == "cosignature" and cb.get("witness_key_id") == cos["key_id"]
            and cb.get("checkpoint_hash") == hashlib.sha256(canonical(b)).hexdigest()
            and cb.get("tree_size") == b["tree_size"] and cb.get("root_hash") == b["root_hash"]
            and cb.get("origin") == origin
            and _sig_ok(witness_keys.get(cos["key_id"]), hashlib.sha256(canonical(cb)).digest(), cos["signature"]))


def count_cosignatures(cp: dict, witness_keys: dict[str, str]) -> int:
    """Distinct pinned witnesses that validly cosigned this checkpoint."""
    return len({c["key_id"] for c in cp.get("cosignatures", []) if check_cosignature(cp, c, witness_keys)})


def check_inclusion(proof: dict, keys: dict[str, str]) -> bool:
    cp = proof["checkpoint"]
    return check_checkpoint(cp, keys) and verify_inclusion(
        proof["seq"] - 1, cp["body"]["tree_size"], bytes.fromhex(proof["leaf_hash"]),
        [bytes.fromhex(p) for p in proof["proof"]], bytes.fromhex(cp["body"]["root_hash"]))


def check_consistency(proof: dict, keys: dict[str, str]) -> bool:
    old, new = proof["old"], proof["new"]
    return check_checkpoint(old, keys) and check_checkpoint(new, keys) and verify_consistency(
        old["body"]["tree_size"], new["body"]["tree_size"], bytes.fromhex(old["body"]["root_hash"]),
        bytes.fromhex(new["body"]["root_hash"]), [bytes.fromhex(p) for p in proof["proof"]])


def main(argv=None) -> int:
    import httpx
    p = argparse.ArgumentParser(description="Verify a Verdictlog stream independently.")
    p.add_argument("--base", required=True); p.add_argument("--stream", required=True)
    p.add_argument("--api-key", required=True)
    p.add_argument("--keys", help="JSON file of pinned public keys ({key_id: hex}); default: fetch /v1/keys")
    p.add_argument("--witness-keys", help="JSON file of pinned witness public keys ({key_id: hex})")
    p.add_argument("--min-cosignatures", type=int, default=0,
                   help="fail unless the latest checkpoint is cosigned by at least this many pinned witnesses")
    a = p.parse_args(argv)
    h = {"Authorization": f"Bearer {a.api_key}"}
    if a.keys:
        keys = json.load(open(a.keys, encoding="utf-8"))
    else:
        print("warning: using keys fetched from the server; pin them with --keys for a stronger check")
        keys = {k["key_id"]: k["public_key"] for k in httpx.get(f"{a.base}/v1/keys", timeout=20).json()["keys"]}
    records, after = [], 0
    while True:
        page = httpx.get(f"{a.base}/v1/streams/{a.stream}/records", params={"after": after}, headers=h, timeout=60).json()
        records += page["records"]
        if not page["next_after"]:
            break
        after = page["next_after"]
    ok, n, err = check_records(records, keys)
    if not ok:
        print(f"FAILED after {n} good records: {err}")
        return 1
    print(f"OK: {n} records: hashes, chain and signatures verified")
    rok, n_signed, rerr = check_review_signatures(records)
    if not rok:
        print(f"FAILED: {rerr}")
        return 1
    print(f"OK: {n_signed} reviewer signature(s) verified against enrolled reviewer keys")
    r = httpx.get(f"{a.base}/v1/streams/{a.stream}/checkpoints/latest", headers=h, timeout=20)
    if r.status_code == 200:
        cp = r.json()
        good = check_checkpoint(cp, keys) and check_checkpoint_matches(cp, records)
        print(("OK" if good else "FAILED") + f": checkpoint at size {cp['body']['tree_size']} "
              f"root {cp['body']['root_hash'][:16]}...")
        if not good:
            return 1
        wkeys = json.load(open(a.witness_keys, encoding="utf-8")) if a.witness_keys else {}
        n_cos = count_cosignatures(cp, wkeys)
        print(f"{'OK' if n_cos >= a.min_cosignatures else 'FAILED'}: {n_cos} valid witness cosignature(s) "
              f"(required {a.min_cosignatures}; {len(cp.get('cosignatures', []))} attached)")
        if n_cos < a.min_cosignatures:
            return 1
    else:
        print("note: no checkpoint yet")
        if a.min_cosignatures:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
