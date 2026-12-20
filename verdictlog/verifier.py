"""Independent Verdictlog verifier. Shares no code with the server.

Checks, using only public keys you pin:
  * that every record and checkpoint belongs to the org and stream you asked for
  * every entry's hash, chain link and signature
  * checkpoint signatures, and that each checkpoint's Merkle root matches
    the records (RFC 6962 hashing)
  * inclusion proofs (one record is in a signed checkpoint)
  * consistency proofs (a later checkpoint extends an earlier one, append-only)
  * reviewer signatures (Ed25519 or WebAuthn passkey): every signed
    decision.reviewed verifies, a passkey's challenge is that exact decision
    with user presence and verification set, and the key, credential, RP ID
    and origin match what was enrolled for that reviewer earlier in the log

CLI:
    verdictlog verify --base http://host:8030 --stream prior-auth --api-key vl_... [--keys keys.json]
        [--org acme-health] [--state verify-state.json] [--witness https://witness.example]

Keys: --keys pins the ledger's public keys ({key_id: hex}); later key changes are
accepted only through the ledger's signed rotation statements (the old key and the
new key both sign each change). Without --keys but with --witness, only ledger keys
the witness was set up to trust are used. `verdictlog pin-keys` writes a keys file.

Truncation: a log that drops records still verifies on its own. Use --state to
remember the last size and root you verified (later runs must extend it), or
--witness to require at least what an outside witness has cosigned.

Receipts: a system that writes to the ledger can keep the signed record it
gets back for each write (the Python client's `receipts=` option). Then

    verdictlog verify-receipts --base http://host:8030 --api-key vl_... --receipts receipts.jsonl [--keys keys.json]

checks every receipt is signed by the ledger and that the log still holds
exactly that record. A log rewritten later, even re-signed with the ledger's
own key, can't match receipts held outside it.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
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
                fn >>= 1
                sn >>= 1
        else:
            r = _node(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def verify_consistency(m: int, n: int, old: bytes, new: bytes, proof: list[bytes]) -> bool:
    if m == n:
        return not proof and old == new
    if not 0 < m < n or not proof:
        return False
    if m & (m - 1) == 0:
        proof = [old, *proof]
    fn, sn = m - 1, n - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = proof[0]
    for c in proof[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = _node(c, fr), _node(c, sr)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = _node(sr, c)
        fn >>= 1
        sn >>= 1
    return fr == old and sr == new and sn == 0


# ---- checks ----
def check_records(
    records: list[dict], keys: dict[str, str], org: str | None = None, stream: str | None = None
) -> tuple[bool, int, str | None]:
    """Hash, chain link and signature of every record. With org/stream, also that every record
    belongs to that log (the ledger key is shared by all of a deployment's logs)."""
    prev = GENESIS
    for i, item in enumerate(records, start=1):
        e = item["entry"]
        if (org is not None and e.get("org") != org) or (stream is not None and e.get("stream") != stream):
            return (
                False,
                i - 1,
                f"record {i}: belongs to {e.get('org')}/{e.get('stream')}, not {org}/{stream}",
            )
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
        if e.get("key_id") != item["key_id"] or not _sig_ok(
            keys.get(item["key_id"]), bytes.fromhex(h), item["signature"]
        ):
            return False, i - 1, f"record {i}: signature invalid or unknown key"
        prev = h
    return True, len(records), None


REVIEW_DOMAIN = b"verdictlog.review/v2\n"


def review_signing_bytes(body: dict, org: str, stream: str) -> bytes:
    return REVIEW_DOMAIN + f"{org}/{stream}\n".encode() + canonical(body)


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _passkey_ok(att: dict, body: dict, enr: dict, org: str, stream: str) -> str | None:
    """W3C WebAuthn assertion checks against the enrolled passkey. Returns a problem or None."""
    try:
        cdj = _b64d(att["client_data_json"])
        cd = json.loads(cdj)
        ad = _b64d(att["authenticator_data"])
        challenge = _b64e(hashlib.sha256(review_signing_bytes(body, org, stream)).digest())
        if cd.get("type") != "webauthn.get" or cd.get("challenge") != challenge or cd.get("crossOrigin"):
            return "passkey assertion is not for this decision"
        if len(ad) < 37 or not ad[32] & 0x01 or not ad[32] & 0x04:
            return "passkey did not confirm user presence and verification"
        if ad[:32] != hashlib.sha256(enr.get("rp_id", "").encode()).digest() or cd.get("origin") != enr.get(
            "origin"
        ):
            return "passkey used for a different site or origin than enrolled"
        if hashlib.sha256(_b64d(att["credential_id"])).hexdigest() != enr.get("credential_id_sha256"):
            return "passkey credential is not the enrolled one"
        pub = serialization.load_der_public_key(_b64d(att["public_key"]))
        data, sig = ad + hashlib.sha256(cdj).digest(), _b64d(att["signature"])
        if isinstance(pub, ec.EllipticCurvePublicKey) and pub.curve.name == "secp256r1":
            pub.verify(sig, data, ec.ECDSA(hashes.SHA256()))
        elif isinstance(pub, Ed25519PublicKey):
            pub.verify(sig, data)
        else:
            return "unsupported passkey algorithm"
        return None
    except (InvalidSignature, ValueError, KeyError, TypeError):
        return "passkey signature invalid"


def check_review_signatures(records: list[dict]) -> tuple[bool, int, str | None]:
    """Check reviewer signatures on their own. Returns (ok, signed_reviews, error)."""
    enrolled: dict[str, list[dict]] = {}
    signed = 0
    for item in records:
        e = item["entry"]
        ev = e.get("event", {})
        if ev.get("type") == "reviewer.enrolled":
            enrolled.setdefault(ev.get("subject"), []).append(ev.get("attrs", {}))
            continue
        att = ev.get("attestation")
        if not att:
            continue
        who = ev.get("actor", {}).get("id")
        body = {k: v for k, v in ev.items() if k != "attestation"}
        org, stream = str(e.get("org", "")), str(e.get("stream", ""))
        if att.get("alg") == "ed25519":
            if not _sig_ok(att.get("key"), review_signing_bytes(body, org, stream), att.get("sig", "")):
                return False, signed, f"record {e.get('seq')}: reviewer signature invalid"
            if not any(a.get("public_key") == att.get("key") for a in enrolled.get(who, [])):
                return (
                    False,
                    signed,
                    f"record {e.get('seq')}: reviewer key was not enrolled for {who} before this review",
                )
        elif att.get("alg") == "webauthn":
            matches = [
                a for a in enrolled.get(who, []) if a.get("webauthn_public_key") == att.get("public_key")
            ]
            if not matches:
                return (
                    False,
                    signed,
                    f"record {e.get('seq')}: passkey was not enrolled for {who} before this review",
                )
            problems = [_passkey_ok(att, body, a, org, stream) for a in matches]
            if all(problems):
                return False, signed, f"record {e.get('seq')}: {problems[0]}"
        else:
            return False, signed, f"record {e.get('seq')}: unknown reviewer signature type"
        signed += 1
    return True, signed, None


def check_checkpoint(
    cp: dict, keys: dict[str, str], org: str | None = None, stream: str | None = None
) -> bool:
    """A checkpoint signed by a pinned key (and, with org/stream, for that log). The `kind` check keeps
    the same key's other signatures (records, reports) from passing as a checkpoint."""
    body = cp["body"]
    if body.get("kind") != "checkpoint" or not isinstance(body.get("tree_size"), int):
        return False
    if (org is not None and body.get("org") != org) or (stream is not None and body.get("stream") != stream):
        return False
    return body.get("key_id") == cp["key_id"] and _sig_ok(
        keys.get(cp["key_id"]), hashlib.sha256(canonical(body)).digest(), cp["signature"]
    )


def check_checkpoint_matches(cp: dict, records: list[dict]) -> bool:
    size = cp["body"]["tree_size"]
    if size < 1 or len(records) < size:
        return False
    root = merkle_root([bytes.fromhex(r["leaf_hash"]) for r in records[:size]])
    return (
        root.hex() == cp["body"]["root_hash"] and records[size - 1]["entry_hash"] == cp["body"]["chain_head"]
    )


def check_cosignature(cp: dict, cos: dict, witness_keys: dict[str, str]) -> bool:
    """A witness cosignature is valid for checkpoint `cp` if its key is pinned,
    its signature verifies, and it names exactly this checkpoint."""
    b = cp["body"]
    cb = cos["body"]
    origin = f"{b.get('log_origin', '')}/{b.get('org', '')}/{b.get('stream', '')}"
    return (
        cb.get("kind") == "cosignature"
        and cb.get("witness_key_id") == cos["key_id"]
        and cb.get("checkpoint_hash") == hashlib.sha256(canonical(b)).hexdigest()
        and cb.get("tree_size") == b["tree_size"]
        and cb.get("root_hash") == b["root_hash"]
        and cb.get("origin") == origin
        and _sig_ok(witness_keys.get(cos["key_id"]), hashlib.sha256(canonical(cb)).digest(), cos["signature"])
    )


def _der_sorted_certs(reply: bytes) -> bytes:
    """The token with its certificate SET in DER order (some TSAs send it unsorted; it isn't signed)."""

    def tlv(off):
        n = reply[off + 1]
        if n < 0x80:
            return off + 2, off + 2 + n
        k = n & 0x7F
        start = off + 2 + k
        return start, start + int.from_bytes(reply[off + 2 : start], "big")

    def kids(a, b):
        out = []
        while a < b:
            _s, e = tlv(a)
            out.append((reply[a], a, e))
            a = e
        return out

    tok = kids(*tlv(0))[1]
    content = kids(*tlv(tok[1]))[1]
    sd = kids(*tlv(content[1]))[0]
    for tag, s, _ in kids(*tlv(sd[1])):
        if tag == 0xA0:
            a, b = tlv(s)
            return reply[:a] + b"".join(sorted(reply[x:y] for _, x, y in kids(a, b))) + reply[b:]
    return reply


def check_timestamps(cp: dict, roots_pem: bytes) -> list[tuple[str, str, str | None]]:
    """[(tsa_url, gen_time, problem or None)] for each RFC 3161 timestamp on the checkpoint: the TSA's
    signature and chain must verify to `roots_pem` and the token must be over this checkpoint's hash."""
    import rfc3161_client as R
    from cryptography import x509

    certs = x509.load_pem_x509_certificates(roots_pem)
    message = canonical(cp["body"])
    out: list[tuple[str, str, str | None]] = []
    for t in cp.get("timestamps") or []:
        url = str(t.get("tsa_url", "?"))
        try:
            raw = base64.b64decode(t["token"], validate=True)
            try:
                resp = R.decode_timestamp_response(raw)
            except ValueError:
                resp = R.decode_timestamp_response(_der_sorted_certs(raw))
            b = R.VerifierBuilder()
            for c in certs:
                b = b.add_root_certificate(c) if c.issuer == c.subject else b.add_intermediate_certificate(c)
            b.build().verify_message(resp, message)
            out.append((url, resp.tst_info.gen_time.strftime("%Y-%m-%dT%H:%M:%SZ"), None))
        except Exception as e:  # noqa: BLE001 - any failure means this token doesn't count
            out.append((url, str(t.get("gen_time", "?")), f"{type(e).__name__}: {e}"[:200]))
    return out


def count_cosignatures(cp: dict, witness_keys: dict[str, str]) -> int:
    """Distinct pinned witnesses that validly cosigned this checkpoint."""
    return len({c["key_id"] for c in cp.get("cosignatures", []) if check_cosignature(cp, c, witness_keys)})


def check_inclusion(proof: dict, keys: dict[str, str]) -> bool:
    cp = proof["checkpoint"]
    return check_checkpoint(cp, keys) and verify_inclusion(
        proof["seq"] - 1,
        cp["body"]["tree_size"],
        bytes.fromhex(proof["leaf_hash"]),
        [bytes.fromhex(p) for p in proof["proof"]],
        bytes.fromhex(cp["body"]["root_hash"]),
    )


def check_consistency(proof: dict, keys: dict[str, str]) -> bool:
    old, new = proof["old"], proof["new"]
    return (
        check_checkpoint(old, keys)
        and check_checkpoint(new, keys)
        and verify_consistency(
            old["body"]["tree_size"],
            new["body"]["tree_size"],
            bytes.fromhex(old["body"]["root_hash"]),
            bytes.fromhex(new["body"]["root_hash"]),
            [bytes.fromhex(p) for p in proof["proof"]],
        )
    )


class _Fail(Exception):
    pass


# ---- keys: pinning and signed key changes (kept apart from the server's code on purpose) ----
def _key_id(pub_hex: str) -> str:
    return hashlib.sha256(bytes.fromhex(pub_hex)).hexdigest()[:16]


def _valid_keys(doc: dict) -> dict[str, str]:
    """{key_id: public hex} from a /v1/keys reply, keeping only keys whose ID matches the key."""
    out = {}
    for k in doc.get("keys", []) if isinstance(doc, dict) else []:
        try:
            if isinstance(k, dict) and len(k["public_key"]) == 64 and _key_id(k["public_key"]) == k["key_id"]:
                out[k["key_id"]] = k["public_key"]
        except (KeyError, TypeError, ValueError):
            continue
    return out


def follow_rotations(trusted: dict[str, str], statements) -> tuple[dict[str, str], list[str]]:
    """Extend pinned keys with every key that a chain of rotation statements vouches for: each statement
    must be signed by an already accepted key (the previous one) and by the new key itself. A key that
    signed two different successors counts as compromised, and neither successor is accepted."""
    keys, problems, good = dict(trusted), [], []
    for st in statements if isinstance(statements, list) else []:
        try:
            b = st["body"]
            if (
                b.get("kind") == "key_rotation"
                and b.get("algorithm") == "Ed25519"
                and isinstance(b.get("public_key"), str)
                and len(b["public_key"]) == 64
                and b.get("key_id") == _key_id(b["public_key"])
                and isinstance(b.get("previous_key_id"), str)
            ):
                good.append(st)
        except (KeyError, TypeError, ValueError, AttributeError):
            continue
    successors: dict[str, set] = {}
    for st in good:
        successors.setdefault(st["body"]["previous_key_id"], set()).add(st["body"]["key_id"])
    changed = True
    while changed:
        changed = False
        for st in good:
            b = st["body"]
            prev, new = b["previous_key_id"], b["key_id"]
            if prev not in keys or new in keys:
                continue
            d = hashlib.sha256(canonical(b)).digest()
            if not (
                _sig_ok(keys[prev], d, str(st.get("signature", "")))
                and _sig_ok(b["public_key"], d, str(st.get("new_key_signature", "")))
            ):
                continue
            if len(successors[prev]) > 1:
                msg = f"key {prev} signed more than one successor key; none of them is accepted (key compromise?)"
                if msg not in problems:
                    problems.append(msg)
                continue
            keys[new] = b["public_key"]
            changed = True
    return keys, problems


def _org_key_ids(doc: dict) -> set[str]:
    return {
        k["key_id"]
        for k in doc.get("keys", [])
        if isinstance(doc, dict)
        if isinstance(k, dict) and k.get("org") and isinstance(k.get("key_id"), str)
    }


def load_org_keys(client, base: str, path: str, headers: dict) -> tuple[dict[str, str], bool]:
    """An org's own signing keys (per-customer keys), from a pin file, extended only through the
    org's own signed key changes."""
    doc = _fetch(client, f"{base}/v1/keys", headers=headers)
    served = _valid_keys(doc)
    pinned = _read_json(path)
    for kid, pub in pinned.items():
        if kid in served and served[kid] != pub:
            print(f"FAILED: the server's key {kid} is not the org key you pinned (key swapped?)")
            return pinned, False
    keys, problems = follow_rotations(pinned, doc.get("org_rotations", []))
    for msg in problems:
        print(f"FAILED: {msg}")
    extra = len(keys) - len(pinned)
    print(
        f"OK: using {len(pinned)} pinned org key(s)"
        + (f", plus {extra} accepted through the org's signed key changes" if extra else "")
    )
    return keys, not problems


def check_org_signed(records: list[dict], org_keys: dict[str, str]) -> tuple[bool, str]:
    """With per-customer keys: from the first record the org's own key signed, every record must be
    signed by the org's keys, so nobody else (not even the log operator) can add to its history."""
    first = next((i for i, r in enumerate(records, 1) if r["key_id"] in org_keys), None)
    if first is None:
        return False, "no record is signed with the org's own keys"
    for i, r in enumerate(records[first - 1 :], start=first):
        if r["key_id"] not in org_keys:
            return (
                False,
                f"record {i} is signed with key {r['key_id']}, not the org's own (it signed from record {first})",
            )
    before = f"; the {first - 1} earlier record(s) predate the org's own key" if first > 1 else ""
    return True, f"records {first}-{len(records)} are signed with the org's own keys{before}"


def load_keys(
    client, base: str, keys_path: str | None, witness_urls=(), headers: dict | None = None
) -> tuple[dict, dict, bool]:
    """The ledger keys to verify with, printing how they were chosen.
    Returns (keys, {witness_url: log keys it trusts}, ok). Org keys the server serves (per-customer
    keys) are included only when nothing is pinned; otherwise pin them with --org-keys."""
    doc = _fetch(client, f"{base}/v1/keys", headers=headers or {})
    org_ids = _org_key_ids(doc)
    served_all = _valid_keys(doc)
    served = {k: v for k, v in served_all.items() if k not in org_ids}
    trust = {}
    for url in witness_urls:
        wdoc = _fetch(client, f"{url.rstrip('/')}/v1/keys")
        t = wdoc.get("trusted_log_public_keys")
        trust[url] = t if isinstance(t, dict) else None
    ok = True
    if keys_path:
        pinned = _read_json(keys_path)
        for kid, pub in pinned.items():
            if kid in served and served[kid] != pub:
                print(f"FAILED: the server's public key {kid} is not the one you pinned (key swapped?)")
                return pinned, trust, False
        keys, problems = follow_rotations(pinned, doc.get("rotations", []))
        for msg in problems:
            print(f"FAILED: {msg}")
            ok = False
        extra = len(keys) - len(pinned)
        print(
            f"OK: using {len(pinned)} pinned ledger key(s)"
            + (f", plus {extra} accepted through the ledger's signed key changes" if extra else "")
        )
    elif any(t for t in trust.values()):
        keys = {k: v for k, v in served.items() if all(t is None or t.get(k) == v for t in trust.values())}
        print(
            f"OK: using {len(keys)} ledger key(s) that the witness was set up to trust, not just the server's word"
        )
    else:
        print("warning: using keys fetched from the server; pin them with --keys for a stronger check")
        keys = served_all
    if org_ids and (keys_path or any(t for t in trust.values())):
        print("note: this org signs its records with its own key(s); pin them with --org-keys")
    unvouched = sorted(k for k in served if k not in keys)
    if unvouched:
        print(
            f"warning: the server also offers key(s) {', '.join(unvouched)} that nothing you trust vouches for; "
            "anything signed with them will fail"
        )
    return keys, trust, ok


def _fetch(client, url: str, **kw) -> dict:
    try:
        r = client.get(url, **kw)
    except Exception as e:  # noqa: BLE001 - report any network problem plainly
        raise _Fail(f"could not reach {url}: {type(e).__name__}: {e}") from None
    if r.status_code != 200:
        raise _Fail(f"{url} answered {r.status_code}: {r.text[:200]}")
    try:
        return r.json()
    except ValueError:
        raise _Fail(f"{url} did not return JSON") from None


def root_at(records: list[dict], size: int) -> str:
    return merkle_root([bytes.fromhex(r["leaf_hash"]) for r in records[:size]]).hex()


def main(argv=None) -> int:
    try:
        return _main(argv)
    except _Fail as e:
        print(f"FAILED: {e}")
        return 2


def main_pin(argv=None) -> int:
    """Write (or safely update) a pinned keys file for a ledger or a witness."""
    import os

    import httpx

    p = argparse.ArgumentParser(
        prog="verdictlog pin-keys",
        description="Save a ledger's or witness's public keys to pin them for later checks.",
    )
    p.add_argument("--base", required=True, help="the ledger (or witness) URL")
    p.add_argument(
        "--out",
        required=True,
        help="JSON file to write; if it exists, it is updated only through "
        "signed key changes from the keys already in it",
    )
    p.add_argument(
        "--witness",
        action="append",
        default=[],
        help="keep only ledger keys this witness was set up to trust (confirms them with a second party)",
    )
    a = p.parse_args(argv)
    client = httpx.Client(timeout=30)
    try:
        doc = _fetch(client, f"{a.base.rstrip('/')}/v1/keys")
        served = _valid_keys(doc)
        if os.path.exists(a.out):
            pinned = _read_json(a.out)
            for kid, pub in pinned.items():
                if kid in served and served[kid] != pub:
                    print(
                        f"FAILED: {a.base} now serves a different public key for {kid} than {a.out} holds; "
                        "not updating"
                    )
                    return 1
            keys, problems = follow_rotations(pinned, doc.get("rotations", []))
            for msg in problems:
                print(f"FAILED: {msg}")
            if problems:
                return 1
            new = sorted(set(keys) - set(pinned))
            unvouched = sorted(set(served) - set(keys))
            if unvouched:
                print(f"warning: not pinning {', '.join(unvouched)}: no key in {a.out} vouches for them")
            note = f"added {len(new)} key(s) through signed key changes" if new else "already up to date"
        else:
            keys = served
            for url in a.witness:
                t = _fetch(client, f"{url.rstrip('/')}/v1/keys").get("trusted_log_public_keys")
                if not isinstance(t, dict):
                    print(f"FAILED: witness {url} does not publish which ledger keys it trusts")
                    return 1
                keys = {k: v for k, v in keys.items() if t.get(k) == v}
            if not keys:
                print("FAILED: no keys to pin" + (" that the witness confirms" if a.witness else ""))
                return 1
            note = (
                f"pinned {len(keys)} key(s), confirmed by {len(a.witness)} witness(es)"
                if a.witness
                else f"pinned {len(keys)} key(s) as the server serves them today (trust on first use)"
            )
    except _Fail as e:
        print(f"FAILED: {e}")
        return 2
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(dict(sorted(keys.items())), f, indent=2)
    print(f"OK: {note}; wrote {a.out}")
    return 0


def _read_json(path: str):
    """Load a JSON file and close it straight away."""
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def check_receipt(rec: dict, keys: dict[str, str]) -> str | None:
    """Why a receipt is not a record the ledger signed, or None if it is."""
    try:
        e = rec["entry"]
        data = canonical(e)
        h = hashlib.sha256(data).hexdigest()
        if h != rec["entry_hash"] or _leaf(data).hex() != rec["leaf_hash"]:
            return "receipt content does not match its hash"
        if e.get("key_id") != rec["key_id"]:
            return "receipt names a different signing key than its entry"
        if rec["key_id"] not in keys:
            return f"signed with key {rec['key_id']}, which is not among the ledger keys you trust"
        if not _sig_ok(keys[rec["key_id"]], bytes.fromhex(h), rec["signature"]):
            return "ledger signature on the receipt is invalid"
        return None
    except (KeyError, TypeError, ValueError, AttributeError):
        return "malformed receipt"


def compare_receipts(
    receipts: list[dict], served: dict[tuple[str, str], list[dict]], keys: dict[str, str]
) -> list[str]:
    """Problems found comparing receipts with the records the log serves now ({(org, stream): records})."""
    problems = []
    for n, rec in enumerate(receipts, start=1):
        bad = check_receipt(rec, keys)
        e = rec.get("entry", {}) if isinstance(rec, dict) else {}
        where = f"receipt {n} ({e.get('org')}/{e.get('stream')} record {e.get('seq')})"
        if bad:
            problems.append(f"{where}: {bad}")
            continue
        records = served.get((e["org"], e["stream"]), [])
        seq = e["seq"]
        if not isinstance(seq, int) or seq < 1 or seq > len(records):
            problems.append(
                f"{where}: the ledger signed this record, but the log now has only {len(records)} "
                "records (records removed after the fact)"
            )
        elif records[seq - 1].get("entry_hash") != rec["entry_hash"]:
            problems.append(
                f"{where}: the ledger signed this record, but the log now holds a different record "
                "at that position (history changed after the fact)"
            )
    return problems


def main_receipts(argv=None) -> int:
    import httpx

    p = argparse.ArgumentParser(
        prog="verdictlog verify-receipts",
        description="Check that a log still holds every record the ledger signed for you.",
    )
    p.add_argument("--base", required=True)
    p.add_argument("--api-key", required=True)
    p.add_argument("--receipts", required=True, help="JSON Lines file the client wrote (receipts=...)")
    p.add_argument(
        "--keys", help="JSON file of pinned ledger public keys ({key_id: hex}); default: fetch /v1/keys"
    )
    p.add_argument("--org-keys", help="JSON file of the org's own pinned signing keys (per-customer keys)")
    a = p.parse_args(argv)
    try:
        receipts = []
        with open(a.receipts, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    item = json.loads(line)
                    receipts.append(item.get("record", item) if isinstance(item, dict) else item)
    except (OSError, ValueError) as e:
        print(f"FAILED: could not read {a.receipts}: {e}")
        return 2
    if not receipts:
        print(f"FAILED: {a.receipts} has no receipts")
        return 1
    client, h = httpx.Client(timeout=60), {"Authorization": f"Bearer {a.api_key}"}
    try:
        keys, _, keys_ok = load_keys(client, a.base, a.keys, headers=h)
        if not keys_ok:
            return 1
        if a.org_keys:
            org_keys, org_ok = load_org_keys(client, a.base, a.org_keys, h)
            if not org_ok:
                return 1
            keys = {**keys, **org_keys}
        served: dict[tuple[str, str], list[dict]] = {}
        for rec in receipts:
            entry = rec.get("entry", {}) if isinstance(rec, dict) else {}
            org, stream = entry.get("org"), entry.get("stream")
            if not isinstance(org, str) or not isinstance(stream, str) or (org, stream) in served:
                continue
            out, after = [], 0
            while True:
                page = _fetch(
                    client, f"{a.base}/v1/streams/{stream}/records", params={"after": after}, headers=h
                )
                out += page.get("records", [])
                nxt = page.get("next_after")
                if not nxt:
                    break
                if not isinstance(nxt, int) or nxt <= after:
                    raise _Fail("server paging did not move forward")
                after = nxt
            served[(org, stream)] = out
    except _Fail as e:
        print(f"FAILED: {e}")
        return 2
    problems = compare_receipts(receipts, served, keys)
    for msg in problems[:50]:
        print(f"FAILED: {msg}")
    if len(problems) > 50:
        print(f"... and {len(problems) - 50} more")
    if problems:
        print(f"FAILED: {len(problems)} of {len(receipts)} receipts don't match the log")
        return 1
    print(
        f"OK: all {len(receipts)} receipts match the log: every record the ledger signed is still there, unchanged"
    )
    return 0


def _main(argv=None) -> int:
    import httpx

    p = argparse.ArgumentParser(description="Verify a Verdictlog stream independently.")
    p.add_argument("--base", required=True)
    p.add_argument("--stream", required=True)
    p.add_argument("--api-key", required=True)
    p.add_argument(
        "--org", help="the org the stream must belong to (default: the org named in its first record)"
    )
    p.add_argument("--keys", help="JSON file of pinned public keys ({key_id: hex}); default: fetch /v1/keys")
    p.add_argument("--witness-keys", help="JSON file of pinned witness public keys ({key_id: hex})")
    p.add_argument(
        "--min-cosignatures",
        type=int,
        default=0,
        help="fail unless the latest checkpoint is cosigned by at least this many pinned witnesses",
    )
    p.add_argument(
        "--state", help="JSON file remembering the last verified size and root; later runs must extend it"
    )
    p.add_argument(
        "--witness",
        action="append",
        default=[],
        help="witness URL; fail if the log is shorter than, or differs from, what it cosigned",
    )
    p.add_argument(
        "--org-keys",
        help="JSON file of the org's own pinned signing keys (per-customer keys); its records must use them",
    )
    p.add_argument(
        "--tsa-roots",
        help="PEM file of timestamp authority root certificates; check the checkpoint's RFC 3161 timestamps",
    )
    p.add_argument(
        "--min-timestamps",
        type=int,
        default=0,
        help="fail unless the latest checkpoint has at least this many valid timestamps (needs --tsa-roots)",
    )
    p.add_argument("--allow-empty", action="store_true", help="accept a stream with no records")
    a = p.parse_args(argv)
    if a.min_timestamps and not a.tsa_roots:
        p.error("--min-timestamps needs --tsa-roots")
    h = {"Authorization": f"Bearer {a.api_key}"}
    client = httpx.Client(timeout=60)
    keys, witness_trust, keys_ok = load_keys(client, a.base, a.keys, a.witness, headers=h)
    if not keys_ok:
        return 1
    org_keys: dict[str, str] = {}
    if a.org_keys:
        org_keys, org_ok = load_org_keys(client, a.base, a.org_keys, h)
        if not org_ok:
            return 1
    log_keys = {k: v for k, v in keys.items() if k not in org_keys}
    records, after = [], 0
    while True:
        page = _fetch(client, f"{a.base}/v1/streams/{a.stream}/records", params={"after": after}, headers=h)
        records += page.get("records", [])
        nxt = page.get("next_after")
        if not nxt:
            break
        if not isinstance(nxt, int) or nxt <= after:
            raise _Fail("server paging did not move forward")
        after = nxt
    if not records and not a.allow_empty:
        print("FAILED: the stream has no records (use --allow-empty if that is expected)")
        return 1
    org = a.org or (records[0]["entry"].get("org") if records else None)
    ok, n, err = check_records(records, {**keys, **org_keys}, org, a.stream)
    if not ok:
        print(f"FAILED after {n} good records: {err}")
        return 1
    print(f"OK: {n} records of {org}/{a.stream}: hashes, chain and signatures verified")
    if a.org_keys and records:
        own_ok, msg = check_org_signed(records, org_keys)
        print(f"{'OK' if own_ok else 'FAILED'}: {msg}")
        if not own_ok:
            return 1
    rok, n_signed, rerr = check_review_signatures(records)
    if not rok:
        print(f"FAILED: {rerr}")
        return 1
    print(f"OK: {n_signed} reviewer signature(s) verified against enrolled reviewer keys")
    r = client.get(f"{a.base}/v1/streams/{a.stream}/checkpoints/latest", headers=h)
    cp, failed = None, False
    if r.status_code == 200:
        cp = r.json()
        # Checkpoints are the log's statements: an org's own key can't sign one.
        served_org = _org_key_ids(_fetch(client, f"{a.base}/v1/keys", headers=h)) if not a.org_keys else set()
        cp_keys = {k: v for k, v in log_keys.items() if k not in served_org}
        good = check_checkpoint(cp, cp_keys, org, a.stream) and check_checkpoint_matches(cp, records)
        print(
            ("OK" if good else "FAILED") + f": checkpoint at size {cp['body'].get('tree_size')} "
            f"root {str(cp['body'].get('root_hash'))[:16]}..."
        )
        if not good:
            return 1
        wkeys = _read_json(a.witness_keys) if a.witness_keys else {}
        if (
            not wkeys and a.witness
        ):  # same trust model as fetched ledger keys: convenient, weaker than pinning
            for url in a.witness:
                for k in _fetch(client, f"{url.rstrip('/')}/v1/keys").get("keys", []):
                    if (
                        isinstance(k, dict)
                        and isinstance(k.get("key_id"), str)
                        and isinstance(k.get("public_key"), str)
                    ):
                        wkeys[k["key_id"]] = k["public_key"]
            print(
                "warning: using witness keys fetched from the witness; pin them with --witness-keys for a stronger check"
            )
        n_cos = count_cosignatures(cp, wkeys)
        print(
            f"{'OK' if n_cos >= a.min_cosignatures else 'FAILED'}: {n_cos} valid witness cosignature(s) "
            f"(required {a.min_cosignatures}; {len(cp.get('cosignatures', []))} attached)"
        )
        # Keep going: comparing with what each witness saw says *why* a seal lacks cosignatures.
        if n_cos < a.min_cosignatures:
            failed = True
        stamps = cp.get("timestamps") or []
        if a.tsa_roots:
            with open(a.tsa_roots, "rb") as f:
                results = check_timestamps(cp, f.read())
            for url, when, problem in results:
                if problem:
                    print(f"FAILED: timestamp from {url} doesn't verify: {problem}")
                else:
                    print(
                        f"OK: timestamped by {url} at {when} (RFC 3161; signature and certificate chain verified)"
                    )
            n_ts = sum(p is None for _, _, p in results)
            if n_ts < a.min_timestamps or any(p for _, _, p in results):
                print(f"FAILED: {n_ts} valid timestamp(s) (required {a.min_timestamps})")
                failed = True
        elif stamps:
            print(f"note: {len(stamps)} RFC 3161 timestamp(s) attached; pass --tsa-roots to check them")
    elif r.status_code == 404:
        print("note: no checkpoint yet")
        if a.min_cosignatures or a.min_timestamps:
            return 1
    else:
        raise _Fail(f"checkpoint request answered {r.status_code}: {r.text[:200]}")
    used = sorted({r["key_id"] for r in records} | ({cp["key_id"]} if cp else set()))
    for url in a.witness:
        trusted = witness_trust.get(url)
        if trusted is None:
            print(f"note: witness {url} does not publish which ledger keys it trusts")
        elif any(trusted.get(k) != keys.get(k) for k in used):
            bad = [k for k in used if trusted.get(k) != keys.get(k)]
            print(f"FAILED: ledger key(s) {', '.join(bad)} are not ones witness {url} was set up to trust")
            failed = True
        else:
            print(f"OK: the {len(used)} ledger key(s) used are ones witness {url} trusts")
        logs = _fetch(client, f"{url.rstrip('/')}/v1/logs")["logs"]
        mine = [
            w for w in logs if cp and w.get("origin") == f"{cp['body'].get('log_origin')}/{org}/{a.stream}"
        ]
        if not mine:
            print(f"note: witness {url} has not cosigned this log yet")
            continue
        wsize, wroot = mine[0]["tree_size"], mine[0]["root_hash"]
        if len(records) < wsize or root_at(records, wsize) != wroot:
            print(
                f"FAILED: witness {url} cosigned size {wsize}, but the log served {len(records)} records "
                "that don't contain it (records dropped or history changed)"
            )
            failed = True
            continue
        print(f"OK: log contains everything witness {url} cosigned (size {wsize})")
    if failed:
        return 1
    if a.state:
        import os

        state = _read_json(a.state) if os.path.exists(a.state) else {}
        key = f"{a.base}|{org}/{a.stream}"
        prev = state.get(key)
        if prev and (len(records) < prev["size"] or root_at(records, prev["size"]) != prev["root"]):
            print(
                f"FAILED: last time this log had {prev['size']} records with root {prev['root'][:16]}...; "
                f"now it serves {len(records)} records that don't extend it (records dropped or history changed)"
            )
            return 1
        if prev:
            print(f"OK: log extends the {prev['size']} records verified last time")
        state[key] = {"size": len(records), "root": root_at(records, len(records))}
        with open(a.state, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
