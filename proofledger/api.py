"""ProofLedger HTTP API (v1).

Run:  python -m uvicorn proofledger.api:get_app --factory --port 8030
"""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import threading
import time
import uuid
from collections import defaultdict, deque

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from pathlib import Path

from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from . import __version__, merkle, service
from .canonical import CanonicalError, canonical_bytes
from .config import Settings
from .db import make_engine
from .keys import KeyRing, verify
from .models import Base, Org, Stream
from .profiles import PROFILES, summarize

log = logging.getLogger("proofledger")


class StreamIn(BaseModel):
    name: str
    profile: str = "generic.v1"


class BatchItem(BaseModel):
    event: dict
    idempotency_key: str | None = Field(default=None, max_length=128)


class BatchIn(BaseModel):
    events: list[BatchItem] = Field(min_length=1)


class RateLimiter:
    def __init__(self, per_minute: int):
        self.per_minute = per_minute
        self.hits: dict[str, deque] = defaultdict(deque)
        self.lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self.lock:
            q = self.hits[key]
            while q and now - q[0] > 60:
                q.popleft()
            if len(q) >= self.per_minute:
                return False
            q.append(now)
            return True


def verify_stream_records(records, keys: KeyRing) -> tuple[bool, int, str | None]:
    prev = service.GENESIS
    for i, r in enumerate(records, start=1):
        entry = json.loads(r.entry_json)
        if entry.get("seq") != i or r.seq != i:
            return False, i - 1, f"record {i}: sequence gap"
        if entry.get("prev_hash") != prev:
            return False, i - 1, f"record {i}: chain link broken"
        h = hashlib.sha256(canonical_bytes(entry)).hexdigest()
        if h != r.entry_hash:
            return False, i - 1, f"record {i}: content does not match its hash"
        pub = keys.public_hex(r.key_id)
        if not pub or not verify(pub, bytes.fromhex(h), r.signature):
            return False, i - 1, f"record {i}: signature invalid"
        prev = h
    return True, len(records), None


def create_app(settings: Settings | None = None, witness_clients: dict | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    engine = make_engine(settings.database_url)
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(engine, expire_on_commit=False)
    keys = KeyRing(settings.keys_dir)
    limiter = RateLimiter(settings.rate_limit_per_minute)

    witness_http = witness_clients or {u: httpx.Client(base_url=u, timeout=10) for u in settings.witness_urls}

    def witness_checkpoint(s: Session, st: Stream, cp) -> None:
        """Ask every configured witness to cosign `cp`; record results. Never raises."""
        if not witness_http:
            return
        export = service.export_checkpoint(cp)
        export.pop("witness_status", None)
        got = 0
        for url, client in witness_http.items():
            if service.has_cosignature(s, cp, url):
                got += 1
                continue
            old = service.last_witnessed_size(s, st, url)
            try:
                for _ in range(2):  # second try uses the size the witness reports
                    proof = [] if old in (0, cp.tree_size) else [
                        p.hex() for p in merkle.consistency_proof(old, service.leaves_for(s, st, cp.tree_size))]
                    r = client.post("/v1/add-checkpoint",
                                    json={"checkpoint": export, "old_size": old, "consistency_proof": proof})
                    if r.status_code == 409 and "witness_size" in r.json():
                        old = int(r.json()["witness_size"])
                        if old > cp.tree_size:
                            break
                        continue
                    break
                if r.status_code == 200:
                    service.add_cosignature(s, cp, url, r.json())
                    got += 1
                else:
                    log.error("witness %s refused checkpoint %s: %s %s", url, cp.tree_size, r.status_code, r.text[:300])
            except (httpx.HTTPError, ValueError) as e:
                log.warning("witness %s unreachable: %s", url, e)
        cp.witness_status = f"cosigned {got}/{len(witness_http)}"
        s.commit()

    def checkpoint_all() -> int:
        """Checkpoint every stream with new records, then (re)try witnesses on each latest checkpoint."""
        made = 0
        with SessionLocal() as s:
            for st in s.scalars(select(Stream)).all():
                org = s.get(Org, st.org_id)
                cp = service.create_checkpoint(s, keys, org, st, settings.log_origin)
                made += cp is not None
                latest = cp or service.latest_checkpoint(s, st)
                if latest and witness_http and not latest.witness_status.startswith(f"cosigned {len(witness_http)}/"):
                    witness_checkpoint(s, st, latest)
        return made

    @contextlib.asynccontextmanager
    async def lifespan(app):
        task = None
        if settings.checkpoint_interval_seconds > 0:
            async def loop():
                while True:
                    await asyncio.sleep(settings.checkpoint_interval_seconds)
                    try:
                        await asyncio.to_thread(checkpoint_all)
                    except Exception:  # keep the loop alive; errors are logged
                        log.exception("checkpoint run failed")
            task = asyncio.create_task(loop())
        yield
        if task:
            task.cancel()

    app = FastAPI(title="ProofLedger", version=__version__, lifespan=lifespan,
                  description="Tamper-evident, independently verifiable records of AI decisions.")
    app.state.checkpoint_all = checkpoint_all

    @app.middleware("http")
    async def request_id(request: Request, call_next):
        rid = request.headers.get("x-request-id") or uuid.uuid4().hex
        response = await call_next(request)
        response.headers["X-Request-ID"] = rid
        return response

    @app.exception_handler(service.NotFound)
    async def _nf(_, e):
        return JSONResponse({"detail": str(e)}, status_code=404)

    @app.exception_handler(service.ConflictError)
    async def _cf(_, e):
        return JSONResponse({"detail": str(e)}, status_code=409)

    @app.exception_handler(CanonicalError)
    async def _ce(_, e):
        return JSONResponse({"detail": str(e)}, status_code=422)

    def get_session():
        with SessionLocal() as s:
            yield s

    def auth(scope: str):
        def dep(authorization: str | None = Header(None), s: Session = Depends(get_session)):
            token = (authorization or "").removeprefix("Bearer ").strip()
            found = service.authenticate(s, token)
            if not found:
                raise HTTPException(401, "missing or invalid API key", headers={"WWW-Authenticate": "Bearer"})
            org, key = found
            if scope not in key.scopes:
                raise HTTPException(403, f"API key lacks scope '{scope}'")
            if not limiter.allow(key.prefix):
                raise HTTPException(429, "rate limit exceeded", headers={"Retry-After": "60"})
            return org
        return dep

    def stream_info(st: Stream) -> dict:
        return {"name": st.name, "profile": st.profile, "size": st.head_seq, "head_hash": st.head_hash,
                "created_at": service.rfc3339(st.created_at)}

    def append_or_422(s, org, name, events, ikeys):
        try:
            return service.append(s, keys, org, name, events, ikeys)
        except ValidationError as e:
            raise HTTPException(422, json.loads(e.json(include_url=False))) from None
        except ValueError as e:
            raise HTTPException(422, str(e)) from None

    # ---------- console ----------
    app.mount("/console", StaticFiles(directory=Path(__file__).parent / "console", html=True), name="console")

    @app.get("/", include_in_schema=False)
    def root():
        return RedirectResponse("/console/")

    # ---------- public ----------
    @app.get("/healthz")
    def healthz():
        return {"ok": True, "version": __version__}

    @app.get("/v1/keys")
    def public_keys():
        return {"keys": keys.public_keys()}

    @app.get("/v1/profiles")
    def profiles():
        return {"profiles": [{"name": p.name, "description": p.description,
                              "outcomes": sorted(p.outcomes) if p.outcomes else None,
                              "rules": [{"key": r.key, "title": r.title, "severity": r.severity} for r in p.rules]}
                             for p in PROFILES.values()]}

    # ---------- streams ----------
    @app.post("/v1/streams", status_code=201)
    def create_stream(body: StreamIn, org=Depends(auth("streams:admin")), s: Session = Depends(get_session)):
        try:
            st = service.create_stream(s, org, body.name, body.profile)
        except ValueError as e:
            raise HTTPException(422, str(e)) from None
        s.commit()
        return stream_info(st)

    @app.get("/v1/streams")
    def list_streams(org=Depends(auth("records:read")), s: Session = Depends(get_session)):
        return {"streams": [stream_info(st) for st in s.scalars(select(Stream).where(Stream.org_id == org.id))]}

    @app.get("/v1/streams/{name}")
    def get_stream(name: str, org=Depends(auth("records:read")), s: Session = Depends(get_session)):
        return stream_info(service.get_stream(s, org, name))

    # ---------- events ----------
    @app.post("/v1/streams/{name}/events")
    def post_event(name: str, event: dict, idempotency_key: str | None = Header(None, max_length=128),
                   org=Depends(auth("events:write")), s: Session = Depends(get_session)):
        [(rec, created)] = append_or_422(s, org, name, [event], [idempotency_key])
        return JSONResponse(service.export_record(rec), status_code=201 if created else 200)

    @app.post("/v1/streams/{name}/events/batch", status_code=201)
    def post_batch(name: str, body: BatchIn, org=Depends(auth("events:write")), s: Session = Depends(get_session)):
        if len(body.events) > settings.max_batch:
            raise HTTPException(413, f"at most {settings.max_batch} events per batch")
        res = append_or_422(s, org, name, [i.event for i in body.events], [i.idempotency_key for i in body.events])
        return {"records": [dict(service.export_record(r), created=c) for r, c in res]}

    @app.get("/v1/streams/{name}/records")
    def get_records(name: str, after: int = Query(0, ge=0), limit: int = Query(1000, ge=1, le=5000),
                    org=Depends(auth("records:read")), s: Session = Depends(get_session)):
        st = service.get_stream(s, org, name)
        rows = service.list_records(s, st, after, limit)
        nxt = rows[-1].seq if len(rows) == limit else None
        return {"stream": st.name, "records": [service.export_record(r) for r in rows], "next_after": nxt}

    @app.get("/v1/streams/{name}/records/{seq}")
    def get_record(name: str, seq: int, org=Depends(auth("records:read")), s: Session = Depends(get_session)):
        st = service.get_stream(s, org, name)
        rows = service.list_records(s, st, seq - 1, 1)
        if not rows or rows[0].seq != seq:
            raise HTTPException(404, "record not found")
        return service.export_record(rows[0])

    # ---------- checkpoints and proofs ----------
    @app.post("/v1/streams/{name}/checkpoints")
    def post_checkpoint(name: str, org=Depends(auth("checkpoints:write")), s: Session = Depends(get_session)):
        st = service.get_stream(s, org, name)
        cp = service.create_checkpoint(s, keys, org, st, settings.log_origin)
        created = cp is not None
        cp = cp or service.latest_checkpoint(s, st)
        if not cp:
            raise HTTPException(409, "stream is empty")
        witness_checkpoint(s, st, cp)
        return JSONResponse(service.export_checkpoint(cp, s), status_code=201 if created else 200)

    @app.get("/v1/streams/{name}/checkpoints/latest")
    def get_latest_checkpoint(name: str, org=Depends(auth("records:read")), s: Session = Depends(get_session)):
        cp = service.latest_checkpoint(s, service.get_stream(s, org, name))
        if not cp:
            raise HTTPException(404, "no checkpoint yet")
        return service.export_checkpoint(cp, s)

    @app.get("/v1/streams/{name}/proofs/inclusion")
    def get_inclusion(name: str, seq: int = Query(..., ge=1), tree_size: int | None = Query(None, ge=1),
                      org=Depends(auth("records:read")), s: Session = Depends(get_session)):
        return service.inclusion(s, service.get_stream(s, org, name), seq, tree_size)

    @app.get("/v1/streams/{name}/proofs/consistency")
    def get_consistency(name: str, old: int = Query(..., ge=1), new: int = Query(..., ge=1),
                        org=Depends(auth("records:read")), s: Session = Depends(get_session)):
        try:
            return service.consistency(s, service.get_stream(s, org, name), old, new)
        except ValueError as e:
            raise HTTPException(422, str(e)) from None

    # ---------- report ----------
    @app.get("/v1/streams/{name}/report")
    def get_report(name: str, org=Depends(auth("records:read")), s: Session = Depends(get_session)):
        st = service.get_stream(s, org, name)
        rows = service.list_records(s, st, 0, 10**9)
        ok, n, err = verify_stream_records(rows, keys)
        items = [{"seq": r.seq, "received_at": json.loads(r.entry_json)["received_at"],
                  "event": json.loads(r.entry_json)["event"]} for r in rows[:n]]
        report = summarize(PROFILES[st.profile], items)
        cp = service.latest_checkpoint(s, st)
        report.update(stream=st.name, verified=ok, records_verified=n, records_total=len(rows), error=err,
                      checkpoint=service.export_checkpoint(cp, s) if cp else None)
        body = {"v": 1, "kind": "report", "generated_at": service.rfc3339(service.utcnow()), "report": report}
        kid, sig = keys.sign(hashlib.sha256(canonical_bytes(body)).digest())
        return {"body": body, "key_id": kid, "signature": sig}

    return app


def get_app() -> FastAPI:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    return create_app()
