"""Signing keys with IDs and rotation.

Keys are Ed25519, stored as PKCS#8 PEM files named "<generation>-<key_id>.pem"
in one directory. The key ID is the first 16 hex characters of SHA-256 over
the raw public key. The highest generation signs; older keys stay published
so records they signed keep verifying.

Key changes are signed. Each new key comes with a rotation statement that the
previous key signs (it authorises the change) and the new key signs (it proves
the new key is held). A verifier that pinned an older key can follow the chain
of statements to accept a genuine new key, and reject a key nobody vouched for.
Statements are kept in "rotations.json" beside the keys.

Keys can also live outside the directory, in a KMS or HSM, so the private key
can't be copied: pass `external` key URIs (e.g. "awskms:///alias/verdictlog").
They sign after the file keys, newest last, and moving from a file key to an
external one is a signed rotation like any other. See verdictlog.kms.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import os
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

_NAME = re.compile(r"^(\d{4,})-([0-9a-f]{16})\.pem$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
ROTATIONS_FILE = "rotations.json"


def key_id_for(public_raw: bytes) -> str:
    return hashlib.sha256(public_raw).hexdigest()[:16]


def verify(public_key_hex: str, message: bytes, signature_hex: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex)).verify(
            bytes.fromhex(signature_hex), message
        )
        return True
    except (InvalidSignature, ValueError):
        return False


def rotation_digest(body: dict) -> bytes:
    """What both keys sign in a rotation statement: SHA-256 of the canonical body."""
    from .canonical import canonical_bytes

    return hashlib.sha256(canonical_bytes(body)).digest()


def follow_rotations(trusted: dict[str, str], statements) -> tuple[dict[str, str], list[str]]:
    """Extend `trusted` ({key_id: public hex}) with every key a chain of valid rotation statements
    vouches for, starting from the trusted keys. Returns (keys, problems). A key that signed two
    different successors is treated as compromised: neither successor is accepted."""
    keys = dict(trusted)
    problems: list[str] = []
    good: list[dict] = []
    for st in statements if isinstance(statements, list) else []:
        try:
            b = st["body"]
            if (
                b.get("kind") != "key_rotation"
                or b.get("algorithm") != "Ed25519"
                or not isinstance(b.get("public_key"), str)
                or not _HEX64.match(b["public_key"])
                or b.get("key_id") != key_id_for(bytes.fromhex(b["public_key"]))
                or not isinstance(b.get("previous_key_id"), str)
            ):
                continue
            good.append(st)
        except (KeyError, TypeError, ValueError, AttributeError):
            continue
    successors: dict[str, set[str]] = {}
    for st in good:
        successors.setdefault(st["body"]["previous_key_id"], set()).add(st["body"]["key_id"])
    forked = {k for k, v in successors.items() if len(v) > 1}
    changed = True
    while changed:
        changed = False
        for st in good:
            b = st["body"]
            prev, new = b["previous_key_id"], b["key_id"]
            if prev not in keys or new in keys:
                continue
            d = rotation_digest(b)
            if not (
                verify(keys[prev], d, str(st.get("signature", "")))
                and verify(b["public_key"], d, str(st.get("new_key_signature", "")))
            ):
                continue
            if prev in forked:
                msg = f"key {prev} signed more than one successor; none of them is accepted"
                if msg not in problems:
                    problems.append(msg)
                continue
            keys[new] = b["public_key"]
            changed = True
    return keys, problems


class Signer(Protocol):
    """An Ed25519 key that can sign. The private part may live anywhere (a file, a KMS, an HSM)."""

    @property
    def public_raw(self) -> bytes: ...

    def sign(self, message: bytes) -> bytes: ...


class _FileSigner:
    def __init__(self, private: Ed25519PrivateKey):
        self._private = private
        self.public_raw = private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

    def sign(self, message: bytes) -> bytes:
        return self._private.sign(message)


@dataclass
class _Key:
    key_id: str
    generation: int
    signer: Signer
    public_hex: str
    source: str = "file"


class KeyRing:
    def __init__(self, directory: str | Path, external: Sequence[str | Signer] = ()):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name == "posix":
            os.chmod(self.dir, 0o700)  # private keys: owner only
        self._external: list[tuple[str, Signer]] = []
        for e in external:
            if isinstance(e, str):
                from .kms import signer_from_uri

                self._external.append((e, signer_from_uri(e)))
            else:
                self._external.append((type(e).__name__, e))
        self._keys: dict[str, _Key] = {}
        self._load()
        if not self._keys:
            self.rotate()
        else:
            self._sign_missing_rotations()

    def _load(self):
        self._keys.clear()
        self._load_files()
        gen = max((k.generation for k in self._keys.values()), default=0)
        for source, signer in self._external:
            raw = bytes(signer.public_raw)
            Ed25519PublicKey.from_public_bytes(raw)  # refuses anything that isn't an Ed25519 key
            kid = key_id_for(raw)
            if kid in self._keys:
                raise ValueError(f"{source}: the same key is configured twice")
            gen += 1
            self._keys[kid] = _Key(kid, gen, signer, raw.hex(), source)

    def _load_files(self):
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
            self._keys[kid] = _Key(kid, int(m.group(1)), _FileSigner(priv), raw.hex())

    def rotate(self) -> str:
        """Create a new signing key; it becomes active. Returns its key ID."""
        if self._external:
            raise ValueError(
                "signing keys are held externally: create a new key there and add it to the end "
                "of VL_SIGNING_KEYS; the rotation is signed on the next start"
            )
        priv = Ed25519PrivateKey.generate()
        raw = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        kid = key_id_for(raw)
        gen = max((k.generation for k in self._keys.values()), default=0) + 1
        pem = priv.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        # Created owner-read/write only (0600), and never over an existing file.
        fd = os.open(self.dir / f"{gen:04d}-{kid}.pem", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
        self._load()
        self._sign_missing_rotations()
        return kid

    # ---- signed key changes ----
    def _read_rotations(self) -> list[dict]:
        p = self.dir / ROTATIONS_FILE
        if not p.exists():
            return []
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []

    def _sign_missing_rotations(self) -> None:
        """Each key after the first gets a statement signed by the key before it and by itself.
        Key rings made before signed rotations existed get theirs on first load."""
        existing = self._read_rotations()
        have = {(st["body"]["previous_key_id"], st["body"]["key_id"]) for st in existing}
        ordered = sorted(self._keys.values(), key=lambda k: k.generation)
        added = []
        for prev, new in itertools.pairwise(ordered):
            if (prev.key_id, new.key_id) in have:
                continue
            body = {
                "v": 1,
                "kind": "key_rotation",
                "algorithm": "Ed25519",
                "previous_key_id": prev.key_id,
                "key_id": new.key_id,
                "public_key": new.public_hex,
                "issued_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
            d = rotation_digest(body)
            added.append(
                {
                    "body": body,
                    "signature": _sign_checked(prev, d),
                    "new_key_signature": _sign_checked(new, d),
                }
            )
        if added:
            tmp = self.dir / (ROTATIONS_FILE + ".tmp")
            tmp.write_text(json.dumps(existing + added, indent=2), encoding="utf-8")
            os.replace(tmp, self.dir / ROTATIONS_FILE)

    def rotations(self) -> list[dict]:
        """Signed statements for every key change, oldest first."""
        return self._read_rotations()

    @property
    def active(self) -> _Key:
        return max(self._keys.values(), key=lambda k: k.generation)

    def sign(self, message: bytes) -> tuple[str, str]:
        k = self.active
        return k.key_id, _sign_checked(k, message)

    def public_keys(self) -> list[dict]:
        act = self.active.key_id
        return [
            {
                "key_id": k.key_id,
                "algorithm": "Ed25519",
                "public_key": k.public_hex,
                "active": k.key_id == act,
            }
            for k in sorted(self._keys.values(), key=lambda k: k.generation)
        ]

    def public_hex(self, key_id: str) -> str | None:
        k = self._keys.get(key_id)
        return k.public_hex if k else None

    def describe(self) -> list[dict]:
        """Where each key lives ("file" or its external URI), oldest first."""
        return [
            {"key_id": k.key_id, "source": k.source, "active": k is self.active}
            for k in sorted(self._keys.values(), key=lambda k: k.generation)
        ]


_ORG = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")


class KeyStore:
    """The log's key ring plus a dedicated ring per customer org (per-customer signing keys).

    The log ring signs checkpoints (tree heads), as a transparency log does. An org with its own
    ring has its records signed by that ring, so a customer can hold the key in their own KMS
    (bring your own key) and pin it; a verifier given `--org-keys` then refuses records of that
    org signed by any other key, including the log operator's. Orgs without a ring keep using
    the log ring. File rings live in <keys_dir>/orgs/<org slug>/; external ones are configured
    with VL_ORG_SIGNING_KEYS, e.g. {"acme": ["awskms:///arn:aws:kms:...:key/..."]}.
    """

    def __init__(
        self,
        directory: str | Path,
        external: Sequence[str | Signer] = (),
        org_external: dict[str, Sequence[str | Signer]] | None = None,
    ):
        self.log = KeyRing(directory, external)
        self.orgs_dir = Path(directory) / "orgs"
        self._org_external = dict(org_external or {})
        self._orgs: dict[str, KeyRing] = {}
        on_disk = {p.name for p in self.orgs_dir.iterdir() if p.is_dir()} if self.orgs_dir.is_dir() else set()
        for slug in sorted(on_disk | set(self._org_external)):
            if not _ORG.match(slug):
                raise ValueError(f"org signing keys: {slug!r} is not an org slug")
            self._orgs[slug] = KeyRing(self.orgs_dir / slug, self._org_external.get(slug, ()))
        shared = {k["key_id"] for k in self.log.public_keys()}
        for slug, ring in self._orgs.items():
            mine = {k["key_id"] for k in ring.public_keys()}
            if mine & shared:
                raise ValueError(f"org {slug}: a signing key is shared with the log or another org")
            shared |= mine

    def for_org(self, slug: str) -> KeyRing:
        """The ring that signs `slug`'s records."""
        return self._orgs.get(slug, self.log)

    def org_ring(self, slug: str) -> KeyRing | None:
        return self._orgs.get(slug)

    def org_slugs(self) -> list[str]:
        return sorted(self._orgs)

    def create_org_ring(self, slug: str) -> KeyRing:
        """Give `slug` its own file key ring (first key created now). Restart servers to use it."""
        if not _ORG.match(slug):
            raise ValueError(f"{slug!r} is not an org slug")
        if slug in self._orgs:
            raise ValueError(f"org {slug} already has its own signing keys")
        self.orgs_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._orgs[slug] = KeyRing(self.orgs_dir / slug)
        return self._orgs[slug]

    def public_hex(self, key_id: str) -> str | None:
        for ring in (self.log, *self._orgs.values()):
            pub = ring.public_hex(key_id)
            if pub:
                return pub
        return None

    def key_org(self, key_id: str) -> str | None:
        """The org a key belongs to, or None for a log key (or an unknown one)."""
        for slug, ring in self._orgs.items():
            if ring.public_hex(key_id):
                return slug
        return None


def _sign_checked(k: _Key, message: bytes) -> str:
    sig = bytes(k.signer.sign(message)).hex()
    if k.source != "file" and not verify(k.public_hex, message, sig):
        raise RuntimeError(f"{k.source} returned a signature that doesn't verify with its public key")
    return sig
