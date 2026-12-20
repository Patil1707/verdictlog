"""Outside witness: an independent service that cosigns checkpoints.

Follows the transparency-log witness model (as used by Certificate
Transparency monitors and Sigsum / C2SP tlog-witness):

* The witness trusts a configured set of log public keys, and a new log key only
  when a chain of the log's signed key-change statements leads to it from one of
  those (both the old and the new key sign each change). Its /v1/keys lists the
  log keys it trusts, so verifiers can confirm a ledger's keys with it.
* For each log (identified by its origin) it remembers the latest checkpoint.
* A new checkpoint is accepted only with a consistency proof from the size the
  witness last saw, so the log can only ever grow.
* Evidence is kept only when the log's own signatures prove misbehaviour, so
  anyone may submit checkpoints without being able to plant false alarms:
  - fork: two checkpoints the log signed with the same size and different roots;
  - rollback: the log signed a smaller tree after (issued_at) a larger one.
  Replays of older checkpoints and bad consistency proofs are just refused.
* Accepted checkpoints get a cosignature from the witness's own key.

The witness should be run by a different party than the log operator
(a customer, insurer, auditor or partner) on separate infrastructure.

Run:  VLW_TRUSTED_LOG_KEYS=<hex>[,<hex>...] python -m uvicorn verdictlog.witness:get_app --factory --port 8040
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import threading
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import DateTime, Integer, String, Text, UniqueConstraint, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from . import merkle
from .canonical import canonical_bytes
from .db import make_engine
from .errors import quiet_validation_errors
from .keys import KeyRing, follow_rotations, key_id_for, verify

log = logging.getLogger("verdictlog.witness")


class WBase(DeclarativeBase):
    pass


class WitnessedLog(WBase):
    __tablename__ = "witnessed_logs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    origin: Mapped[str] = mapped_column(String(300), unique=True)
    tree_size: Mapped[int] = mapped_column(Integer)
    root_hash: Mapped[str] = mapped_column(String(64))
    checkpoint_json: Mapped[str] = mapped_column(Text)
    cosignature_json: Mapped[str] = mapped_column(Text)
    updated_at: Mapped[datetime] = mapped_column(DateTime)


class Evidence(WBase):
    """Checkpoints that contradict what the witness already saw (forks, rollbacks)."""

    __tablename__ = "evidence"
    __table_args__ = (UniqueConstraint("origin", "checkpoint_hash"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    origin: Mapped[str] = mapped_column(String(300))
    kind: Mapped[str] = mapped_column(String(20))
    checkpoint_hash: Mapped[str] = mapped_column(String(64))
    checkpoint_json: Mapped[str] = mapped_column(Text)
    known_json: Mapped[str] = mapped_column(Text)
    recorded_at: Mapped[datetime] = mapped_column(DateTime)


class TrustedLogKey(WBase):
    """Log keys learned through the log's signed key changes (the configured ones aren't stored)."""

    __tablename__ = "trusted_log_keys"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    key_id: Mapped[str] = mapped_column(String(16), unique=True)
    public_key: Mapped[str] = mapped_column(String(64))
    rotation_json: Mapped[str] = mapped_column(Text)
    added_at: Mapped[datetime] = mapped_column(DateTime)


class SignedCheckpoint(BaseModel):
    body: dict
    key_id: str
    signature: str


class AddCheckpoint(BaseModel):
    checkpoint: SignedCheckpoint
    old_size: int = Field(ge=0)
    consistency_proof: list[str] = Field(default_factory=list, max_length=64)
    key_rotations: list[dict] = Field(default_factory=list, max_length=256)


def origin_of(body: dict) -> str:
    return f"{body.get('log_origin', '')}/{body.get('org', '')}/{body.get('stream', '')}"


def checkpoint_hash(body: dict) -> str:
    return hashlib.sha256(canonical_bytes(body)).hexdigest()


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def create_witness_app(
    database_url: str,
    keys_dir: str,
    trusted_log_keys: list[str],
    auto_migrate: bool = True,
    signing_keys: tuple = (),
) -> FastAPI:
    from .migrate import WITNESS, ensure_schema

    engine = make_engine(database_url)
    ensure_schema(engine, WITNESS, auto_upgrade=auto_migrate)
    SessionLocal = sessionmaker(engine, expire_on_commit=False)
    keys = KeyRing(keys_dir, signing_keys)
    trusted = {key_id_for(bytes.fromhex(k)): k for k in trusted_log_keys if k}
    with SessionLocal() as s:
        for t in s.scalars(select(TrustedLogKey)):
            trusted.setdefault(t.key_id, t.public_key)
    lock = threading.Lock()

    @contextlib.asynccontextmanager
    async def lifespan(app):
        yield
        engine.dispose()

    app = FastAPI(title="Verdictlog witness", version="1", lifespan=lifespan)
    quiet_validation_errors(app)
    # Everything a witness publishes is public; let a verify page opened anywhere read it.
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET"], allow_credentials=False)

    def get_session():
        with SessionLocal() as s:
            yield s

    def record_evidence(s: Session, origin: str, kind: str, cp: dict, known: WitnessedLog):
        h = checkpoint_hash(cp["body"])
        if not s.scalars(
            select(Evidence).where(Evidence.origin == origin, Evidence.checkpoint_hash == h)
        ).first():
            s.add(
                Evidence(
                    origin=origin,
                    kind=kind,
                    checkpoint_hash=h,
                    checkpoint_json=json.dumps(cp),
                    known_json=known.checkpoint_json,
                    recorded_at=_now(),
                )
            )
            s.commit()
        log.error("%s detected for %s", kind, origin)

    def learn_log_key(s: Session, key_id: str, statements: list[dict]) -> str | None:
        """Trust `key_id` if the log's signed key changes lead to it from a trusted key. Returns its public key."""
        extended, problems = follow_rotations(trusted, statements)
        for p in problems:
            log.error("log key changes rejected: %s", p)
        pub = extended.get(key_id)
        if not pub:
            return None
        for kid, hexkey in extended.items():
            if kid not in trusted:
                via = next(
                    (
                        st
                        for st in statements
                        if isinstance(st, dict)
                        and isinstance(st.get("body"), dict)
                        and st["body"].get("key_id") == kid
                    ),
                    {},
                )
                s.add(
                    TrustedLogKey(
                        key_id=kid, public_key=hexkey, rotation_json=json.dumps(via), added_at=_now()
                    )
                )
                trusted[kid] = hexkey
                log.info("now trusting log key %s through the log's signed key change", kid)
        s.commit()
        return pub

    @app.get("/v1/keys")
    def witness_keys():
        return {
            "keys": keys.public_keys(),
            "rotations": keys.rotations(),
            "trusted_log_keys": sorted(trusted),
            "trusted_log_public_keys": dict(sorted(trusted.items())),
        }

    @app.post("/v1/add-checkpoint")
    def add_checkpoint(req: AddCheckpoint, s: Session = Depends(get_session)):
        cp = req.checkpoint.model_dump()
        body = cp["body"]
        if body.get("kind") != "checkpoint" or body.get("key_id") != cp["key_id"]:
            raise HTTPException(422, "not a checkpoint")
        pub = trusted.get(cp["key_id"])
        if not pub and req.key_rotations:
            with lock:
                pub = learn_log_key(s, cp["key_id"], req.key_rotations)
        if not pub:
            raise HTTPException(403, "checkpoint is not signed by a log key this witness trusts")
        if not verify(pub, hashlib.sha256(canonical_bytes(body)).digest(), cp["signature"]):
            raise HTTPException(403, "checkpoint signature invalid")
        size, root = body.get("tree_size"), body.get("root_hash")
        if not isinstance(size, int) or size < 1 or not isinstance(root, str) or len(root) != 64:
            raise HTTPException(422, "bad tree_size or root_hash")
        origin = origin_of(body)
        with lock:
            known = s.scalars(select(WitnessedLog).where(WitnessedLog.origin == origin)).first()
            # Contradictions first, whatever old_size the submitter claims: both checkpoints carry the log's
            # own signature, so keeping them as evidence can't be abused to plant a false alarm.
            if known:
                known_issued = json.loads(known.checkpoint_json)["body"].get("issued_at", "")
                if (
                    size < known.tree_size and str(body.get("issued_at", "")) > known_issued
                ):  # RFC 3339 UTC sorts
                    record_evidence(s, origin, "rollback", cp, known)
                    raise HTTPException(409, "rollback: the log signed a smaller tree after a larger one")
                if size == known.tree_size and root != known.root_hash:
                    record_evidence(s, origin, "fork", cp, known)
                    raise HTTPException(409, "fork: different root for an already witnessed size")
            known_size = known.tree_size if known else 0
            if req.old_size != known_size:
                return JSONResponse(
                    {
                        "detail": "old_size does not match what this witness has seen",
                        "witness_size": known_size,
                    },
                    status_code=409,
                )
            if known:
                if size < known.tree_size:
                    raise HTTPException(409, "stale: an older checkpoint than one already witnessed")
                if size == known.tree_size:
                    return json.loads(known.cosignature_json)
                try:
                    proof = [bytes.fromhex(p) for p in req.consistency_proof]
                except ValueError:
                    raise HTTPException(422, "consistency proof must be hex") from None
                if not merkle.verify_consistency(
                    known.tree_size, size, bytes.fromhex(known.root_hash), bytes.fromhex(root), proof
                ):
                    # Not evidence: whoever submitted it may simply have sent a wrong proof.
                    raise HTTPException(409, "consistency proof does not verify")
            cos_body = {
                "v": 1,
                "kind": "cosignature",
                "origin": origin,
                "tree_size": size,
                "root_hash": root,
                "checkpoint_hash": checkpoint_hash(body),
                "witnessed_at": _now().strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "witness_key_id": keys.active.key_id,
            }
            kid, sig = keys.sign(hashlib.sha256(canonical_bytes(cos_body)).digest())
            cos = {"body": cos_body, "key_id": kid, "signature": sig}
            if known:
                known.tree_size, known.root_hash = size, root
                known.checkpoint_json, known.cosignature_json, known.updated_at = (
                    json.dumps(cp),
                    json.dumps(cos),
                    _now(),
                )
            else:
                s.add(
                    WitnessedLog(
                        origin=origin,
                        tree_size=size,
                        root_hash=root,
                        checkpoint_json=json.dumps(cp),
                        cosignature_json=json.dumps(cos),
                        updated_at=_now(),
                    )
                )
            s.commit()
            return cos

    @app.get("/v1/logs")
    def logs(s: Session = Depends(get_session)):
        return {
            "logs": [
                {
                    "origin": w.origin,
                    "tree_size": w.tree_size,
                    "root_hash": w.root_hash,
                    "cosignature": json.loads(w.cosignature_json),
                }
                for w in s.scalars(select(WitnessedLog))
            ]
        }

    @app.get("/v1/evidence")
    def evidence(s: Session = Depends(get_session)):
        return {
            "evidence": [
                {
                    "origin": e.origin,
                    "kind": e.kind,
                    "checkpoint": json.loads(e.checkpoint_json),
                    "previously_witnessed": json.loads(e.known_json),
                    "recorded_at": e.recorded_at.isoformat() + "Z",
                }
                for e in s.scalars(select(Evidence))
            ]
        }

    return app


def get_app() -> FastAPI:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    trusted = [k.strip() for k in os.environ.get("VLW_TRUSTED_LOG_KEYS", "").split(",") if k.strip()]
    if not trusted:
        raise SystemExit("set VLW_TRUSTED_LOG_KEYS to the log's public key(s) (hex, comma-separated)")
    return create_witness_app(
        os.environ.get("VLW_DATABASE_URL", "sqlite:///./data/witness.db"),
        os.environ.get("VLW_KEYS_DIR", "./data/witness_keys"),
        trusted,
        signing_keys=tuple(k.strip() for k in os.environ.get("VLW_SIGNING_KEYS", "").split(",") if k.strip()),
    )
