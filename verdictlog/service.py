"""Core operations: orgs, keys, streams, appending, checkpoints and proofs.

Entry format (the exact bytes hashed and signed):
    {"v": 1, "org": slug, "stream": name, "seq": n, "received_at": RFC 3339 UTC,
     "prev_hash": hex, "key_id": hex16, "event": {...}}
entry_hash = SHA-256(entry)        -> links the hash chain (prev_hash)
leaf_hash  = SHA-256(0x00 || entry) -> Merkle leaf (RFC 6962)
signature  = Ed25519(entry_hash bytes)
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import threading
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import merkle
from .canonical import canonical_bytes, sha256_hex
from .keys import KeyRing
from .models import ApiKey, Checkpoint, Cosignature, Org, Record, Stream
from .profiles import PROFILES
from .reviewers import attestation_problem
from .schema import Event, parse_timestamp

GENESIS = "0" * 64
SCOPES = {"events:write", "records:read", "checkpoints:write", "streams:admin", "reviewers:admin"}
# Events that describe who may review (enrolment, credential checks) need reviewers:admin as well as
# events:write, so an ordinary integration key can't enrol a key for a clinician.
ADMIN_EVENT_TYPES = {"reviewer.enrolled", "credential.verified"}
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")
_append_lock = threading.Lock()  # serialises appends within one process (SQLite); Postgres also row-locks
MAX_CLOCK_SKEW = timedelta(minutes=10)  # occurred_at may be at most this far ahead of the ledger's clock


class ConflictError(Exception):
    pass


class NotFound(Exception):
    pass


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def rfc3339(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


# ---------- orgs and keys ----------
def create_org(s: Session, slug: str, name: str) -> Org:
    if not NAME_RE.match(slug):
        raise ValueError("org slug: 2-63 chars, lowercase letters, digits, dashes")
    org = Org(slug=slug, name=name, created_at=utcnow())
    s.add(org)
    s.flush()
    return org


def create_api_key(s: Session, org: Org, scopes: list[str], label: str = "") -> str:
    bad = set(scopes) - SCOPES
    if bad or not scopes:
        raise ValueError(f"unknown or empty scopes: {sorted(bad)}; valid: {sorted(SCOPES)}")
    prefix = secrets.token_hex(6)
    secret = secrets.token_urlsafe(32)
    s.add(
        ApiKey(
            org_id=org.id,
            prefix=prefix,
            secret_hash=sha256_hex(secret.encode()),
            scopes=sorted(set(scopes)),
            label=label,
            created_at=utcnow(),
        )
    )
    s.flush()
    return f"vl_{prefix}_{secret}"


def authenticate(s: Session, token: str) -> tuple[Org, ApiKey] | None:
    m = re.fullmatch(r"vl_([0-9a-f]{12})_([A-Za-z0-9_-]{20,})", token or "")
    if not m:
        return None
    key = s.scalars(select(ApiKey).where(ApiKey.prefix == m.group(1))).first()
    if not key or key.revoked_at is not None:
        return None
    if not hmac.compare_digest(key.secret_hash, sha256_hex(m.group(2).encode())):
        return None
    org = s.get(Org, key.org_id)
    return (org, key) if org is not None else None


def revoke_api_key(s: Session, prefix: str) -> bool:
    key = s.scalars(select(ApiKey).where(ApiKey.prefix == prefix)).first()
    if not key:
        return False
    key.revoked_at = utcnow()
    return True


# ---------- streams ----------
def create_stream(s: Session, org: Org, name: str, profile: str) -> Stream:
    if not NAME_RE.match(name):
        raise ValueError("stream name: 2-63 chars, lowercase letters, digits, dashes")
    if profile not in PROFILES:
        raise ValueError(f"unknown profile; available: {sorted(PROFILES)}")
    if s.scalars(select(Stream).where(Stream.org_id == org.id, Stream.name == name)).first():
        raise ConflictError("stream already exists")
    st = Stream(org_id=org.id, name=name, profile=profile, created_at=utcnow(), head_seq=0, head_hash=GENESIS)
    s.add(st)
    s.flush()
    return st


def get_stream(s: Session, org: Org, name: str, lock: bool = False) -> Stream:
    q = select(Stream).where(Stream.org_id == org.id, Stream.name == name)
    if lock:
        q = q.with_for_update()
    st = s.scalars(q).first()
    if not st:
        raise NotFound("stream not found")
    return st


# ---------- appending ----------
def validate_event(stream: Stream, raw: dict, org_slug: str) -> Event:
    ev = Event.model_validate(raw)
    PROFILES[stream.profile].validate(ev)
    if ev.occurred_at and parse_timestamp(ev.occurred_at) > datetime.now(timezone.utc) + MAX_CLOCK_SKEW:
        raise ValueError("occurred_at is in the future")
    if ev.attestation is not None:
        problem = attestation_problem(ev.payload(), org_slug, stream.name)
        if problem:
            raise ValueError(f"reviewer signature rejected: {problem}")
    return ev


def _enrollments(s: Session, stream: Stream, reviewer_id: str) -> list[dict]:
    rows = s.scalars(
        select(Record.entry_json)
        .where(
            Record.stream_id == stream.id,
            Record.event_type == "reviewer.enrolled",
            Record.subject == reviewer_id,
        )
        .order_by(Record.seq)
    )
    return [json.loads(r)["event"].get("attrs", {}) for r in rows]


def _check_signed_review(
    s: Session,
    org: Org,
    stream: Stream,
    payload: dict,
    digest: str,
    batch_enrolled: dict[str, list[dict]],
    batch_digests: set[str],
) -> None:
    """A signed review is accepted only if a key enrolled for that reviewer earlier in this stream
    verifies it, and only once. Otherwise one ordinary write key could add a signature the
    independent verifier must reject, and the append-only log would fail verification for good."""
    who = payload["actor"]["id"]
    enrolled = _enrollments(s, stream, who) + batch_enrolled.get(who, [])
    if not enrolled:
        raise ValueError(f"reviewer signature rejected: no key is enrolled for {who} in this stream")
    problems = [attestation_problem(payload, org.slug, stream.name, a) for a in enrolled]
    if all(problems):
        raise ValueError(f"reviewer signature rejected: {problems[-1]}")
    if (
        digest in batch_digests
        or s.scalars(
            select(Record.id).where(
                Record.stream_id == stream.id,
                Record.subject == payload["subject"],
                Record.event_type == "decision.reviewed",
                Record.request_digest == digest,
            )
        ).first()
    ):
        raise ConflictError("this signed review is already recorded")


def append(
    s: Session,
    keys: KeyRing,
    org: Org,
    stream_name: str,
    raw_events: list[dict],
    idempotency_keys: list[str | None] | None = None,
) -> list[tuple[Record, bool]]:
    """Validate then append events atomically. Returns [(record, created)].

    An idempotency key seen before returns the original record (created=False);
    reusing a key with a different event raises ConflictError.
    """
    idempotency_keys = idempotency_keys or [None] * len(raw_events)
    if len(idempotency_keys) != len(raw_events):
        raise ValueError("one idempotency key slot per event")
    with _append_lock:
        try:
            return _append_locked(s, keys, org, stream_name, raw_events, idempotency_keys)
        except Exception:
            s.rollback()
            raise


def _append_locked(
    s: Session,
    keys: KeyRing,
    org: Org,
    stream_name: str,
    raw_events: list[dict],
    idempotency_keys: list[str | None],
) -> list[tuple[Record, bool]]:
    stream = get_stream(s, org, stream_name, lock=True)
    events = [validate_event(stream, r, org.slug) for r in raw_events]
    out: list[tuple[Record, bool]] = []
    seen: dict[str, Record] = {}
    batch_enrolled: dict[str, list[dict]] = {}
    batch_digests: set[str] = set()
    for ev, ikey in zip(events, idempotency_keys, strict=False):
        payload = ev.payload()
        digest = sha256_hex(canonical_bytes(payload))
        if ikey:
            prior = (
                seen.get(ikey)
                or s.scalars(
                    select(Record).where(Record.stream_id == stream.id, Record.idempotency_key == ikey)
                ).first()
            )
            if prior:
                if prior.request_digest != digest:
                    raise ConflictError(f"idempotency key '{ikey}' was already used for a different event")
                out.append((prior, False))
                continue
        if ev.attestation is not None:
            _check_signed_review(s, org, stream, payload, digest, batch_enrolled, batch_digests)
            batch_digests.add(digest)
        if ev.type == "reviewer.enrolled":
            batch_enrolled.setdefault(ev.subject, []).append(payload.get("attrs", {}))
        now = utcnow()
        kid = keys.active.key_id
        entry = {
            "v": 1,
            "org": org.slug,
            "stream": stream.name,
            "seq": (seq := stream.head_seq + 1),
            "received_at": rfc3339(now),
            "prev_hash": stream.head_hash,
            "key_id": kid,
            "event": payload,
        }
        data = canonical_bytes(entry)
        entry_hash = sha256_hex(data)
        signed_kid, sig = keys.sign(bytes.fromhex(entry_hash))
        if signed_kid != kid:
            raise RuntimeError("signing key rotated mid-write; retry")
        rec = Record(
            stream_id=stream.id,
            seq=entry["seq"],
            subject=ev.subject,
            event_type=ev.type,
            received_at=now,
            idempotency_key=ikey,
            request_digest=digest,
            entry_json=data.decode("utf-8"),
            entry_hash=entry_hash,
            leaf_hash=merkle.leaf_hash(data).hex(),
            key_id=kid,
            signature=sig,
        )
        s.add(rec)
        stream.head_seq, stream.head_hash = seq, entry_hash
        if ikey:
            seen[ikey] = rec
        out.append((rec, True))
    try:
        s.flush()
    except IntegrityError as e:  # another writer won a race; caller retries
        raise ConflictError("concurrent write, please retry") from e
    s.commit()
    return out


def export_record(r: Record) -> dict:
    return {
        "entry": json.loads(r.entry_json),
        "entry_hash": r.entry_hash,
        "leaf_hash": r.leaf_hash,
        "key_id": r.key_id,
        "signature": r.signature,
    }


def list_records(s: Session, stream: Stream, after_seq: int = 0, limit: int = 1000) -> list[Record]:
    return list(
        s.scalars(
            select(Record)
            .where(Record.stream_id == stream.id, Record.seq > after_seq)
            .order_by(Record.seq)
            .limit(limit)
        )
    )


def _leaves(s: Session, stream: Stream, size: int) -> list[bytes]:
    rows = (
        s.execute(
            select(Record.leaf_hash)
            .where(Record.stream_id == stream.id, Record.seq <= size)
            .order_by(Record.seq)
        )
        .scalars()
        .all()
    )
    if len(rows) != size:
        raise RuntimeError("record gap detected")
    return [bytes.fromhex(h) for h in rows]


# ---------- checkpoints (signed tree heads) ----------
def create_checkpoint(
    s: Session, keys: KeyRing, org: Org, stream: Stream, log_origin: str = "localhost"
) -> Checkpoint | None:
    """Sign the current tree head. Returns None if nothing new since the last checkpoint."""
    size = stream.head_seq
    last = latest_checkpoint(s, stream)
    if size == 0 or (last and last.tree_size >= size):
        return None
    root = merkle.root(_leaves(s, stream, size)).hex()
    now = utcnow()
    body = {
        "v": 1,
        "kind": "checkpoint",
        "log_origin": log_origin,
        "org": org.slug,
        "stream": stream.name,
        "tree_size": size,
        "root_hash": root,
        "chain_head": stream.head_hash,
        "issued_at": rfc3339(now),
        "key_id": keys.active.key_id,
    }
    data = canonical_bytes(body)
    kid, sig = keys.sign(hashlib.sha256(data).digest())
    cp = Checkpoint(
        stream_id=stream.id,
        tree_size=size,
        body_json=data.decode("utf-8"),
        root_hash=root,
        key_id=kid,
        signature=sig,
        issued_at=now,
    )
    s.add(cp)
    s.commit()
    return cp


def latest_checkpoint(s: Session, stream: Stream) -> Checkpoint | None:
    return s.scalars(
        select(Checkpoint)
        .where(Checkpoint.stream_id == stream.id)
        .order_by(Checkpoint.tree_size.desc())
        .limit(1)
    ).first()


def checkpoint_at(s: Session, stream: Stream, size: int) -> Checkpoint:
    cp = s.scalars(
        select(Checkpoint).where(Checkpoint.stream_id == stream.id, Checkpoint.tree_size == size)
    ).first()
    if not cp:
        raise NotFound(f"no checkpoint at tree size {size}")
    return cp


def export_checkpoint(cp: Checkpoint, s: Session | None = None) -> dict:
    out = {
        "body": json.loads(cp.body_json),
        "key_id": cp.key_id,
        "signature": cp.signature,
        "witness_status": cp.witness_status,
    }
    if s is not None:
        out["cosignatures"] = [
            {
                "body": json.loads(c.body_json),
                "key_id": c.witness_key_id,
                "signature": c.signature,
                "witness_url": c.witness_url,
            }
            for c in s.scalars(
                select(Cosignature).where(Cosignature.checkpoint_id == cp.id).order_by(Cosignature.id)
            )
        ]
    return out


def leaves_for(s: Session, stream: Stream, size: int) -> list[bytes]:
    return _leaves(s, stream, size)


def last_witnessed_size(s: Session, stream: Stream, witness_url: str) -> int:
    row = s.execute(
        select(Checkpoint.tree_size)
        .join(Cosignature, Cosignature.checkpoint_id == Checkpoint.id)
        .where(Checkpoint.stream_id == stream.id, Cosignature.witness_url == witness_url)
        .order_by(Checkpoint.tree_size.desc())
        .limit(1)
    ).first()
    return row[0] if row else 0


def has_cosignature(s: Session, cp: Checkpoint, witness_url: str) -> bool:
    return (
        s.scalars(
            select(Cosignature).where(
                Cosignature.checkpoint_id == cp.id, Cosignature.witness_url == witness_url
            )
        ).first()
        is not None
    )


def add_cosignature(s: Session, cp: Checkpoint, witness_url: str, cos: dict) -> Cosignature:
    c = Cosignature(
        checkpoint_id=cp.id,
        witness_key_id=cos["key_id"],
        witness_url=witness_url,
        body_json=canonical_bytes(cos["body"]).decode("utf-8"),
        signature=cos["signature"],
        received_at=utcnow(),
    )
    s.add(c)
    s.flush()
    return c


def inclusion(s: Session, stream: Stream, seq: int, tree_size: int | None = None) -> dict:
    cp = checkpoint_at(s, stream, tree_size) if tree_size else latest_checkpoint(s, stream)
    if not cp or seq > cp.tree_size or seq < 1:
        raise NotFound("record is not covered by a checkpoint yet")
    leaves = _leaves(s, stream, cp.tree_size)
    proof = merkle.inclusion_proof(seq - 1, leaves)
    return {
        "seq": seq,
        "tree_size": cp.tree_size,
        "leaf_hash": leaves[seq - 1].hex(),
        "proof": [p.hex() for p in proof],
        "checkpoint": export_checkpoint(cp, s),
    }


def consistency(s: Session, stream: Stream, old_size: int, new_size: int) -> dict:
    old_cp, new_cp = checkpoint_at(s, stream, old_size), checkpoint_at(s, stream, new_size)
    if old_size > new_size:
        raise ValueError("old size must not exceed new size")
    proof = merkle.consistency_proof(old_size, _leaves(s, stream, new_size))
    return {
        "old": export_checkpoint(old_cp, s),
        "new": export_checkpoint(new_cp, s),
        "proof": [p.hex() for p in proof],
    }
