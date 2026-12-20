"""Verdictlog HTTP API (v1).

Run:  python -m uvicorn verdictlog.api:get_app --factory --port 8030
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import re
import threading
import time
import uuid
from collections import defaultdict, deque
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi import Path as FPath
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import Table, select
from sqlalchemy.orm import Session, sessionmaker

from . import __version__, guard, service
from .canonical import CanonicalError, canonical_bytes
from .config import Settings
from .db import make_engine
from .errors import clean_errors, quiet_validation_errors
from .keys import KeyStore, follow_rotations, key_id_for, verify
from .migrate import LEDGER, current, ensure_schema
from .models import Org, RateCounter, Stream
from .profiles import PROFILES, describe, summarize
from .reviewers import b64url_encode, review_challenge, review_signing_bytes
from .selfcheck import SelfChecker, verify_stream_records

log = logging.getLogger("verdictlog")
MAX_INT = 2**53 - 1  # the largest sequence number / tree size the API accepts (RFC 8785 safe integer)
_TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$")


class StreamIn(BaseModel):
    name: str
    profile: str = "generic.v1"


class BatchItem(BaseModel):
    event: dict
    idempotency_key: str | None = Field(default=None, max_length=128)


class BatchIn(BaseModel):
    events: list[BatchItem] = Field(min_length=1)


class RateLimiter:
    """In-memory sliding window. Per process: use DatabaseRateLimiter when running several."""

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


class DatabaseRateLimiter:
    """Fixed one-minute windows counted in the database, so all server processes share the limit."""

    def __init__(self, per_minute: int, engine):
        self.per_minute, self.engine = per_minute, engine
        if engine.dialect.name == "postgresql":
            from sqlalchemy.dialects.postgresql import insert as pg_insert

            self._insert: Callable[..., Any] = pg_insert
        elif engine.dialect.name == "sqlite":
            from sqlalchemy.dialects.sqlite import insert as sqlite_insert

            self._insert = sqlite_insert
        else:  # pragma: no cover
            raise ValueError(f"database rate limiting is not supported on {engine.dialect.name}")
        self._calls = 0

    def allow(self, key: str) -> bool:
        window = int(time.time() // 60)
        t = cast(Table, RateCounter.__table__)
        stmt = self._insert(t).values(key_prefix=key, window=window, count=1)
        stmt = stmt.on_conflict_do_update(
            index_elements=[t.c.key_prefix, t.c.window], set_={"count": t.c.count + 1}
        ).returning(t.c.count)
        with self.engine.begin() as conn:
            count = conn.execute(stmt).scalar_one()
            self._calls += 1
            if self._calls % 1000 == 0:  # tidy up old windows now and then
                conn.execute(t.delete().where(t.c.window < window - 5))
        return count <= self.per_minute


class BodyLimitMiddleware:
    """Refuse request bodies above max_bytes with 413, without reading them into memory first."""

    def __init__(self, app, max_bytes: int):
        self.app, self.max_bytes = app, max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        length = dict(scope.get("headers") or []).get(b"content-length")
        if length is not None and (not length.isdigit() or int(length) > self.max_bytes):
            return await self._reject(send)
        seen, started, refused = 0, False, False

        async def tracking_send(message):
            nonlocal started
            if refused:  # we already answered 413; drop whatever the app tries to send
                return
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        async def limited_receive():
            nonlocal seen, refused
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > self.max_bytes:
                    if not started and not refused:
                        refused = True
                        await self._reject(send)
                    raise _BodyTooLarge()
            return message

        with contextlib.suppress(_BodyTooLarge):
            await self.app(scope, limited_receive, tracking_send)

    async def _reject(self, send):
        body = json.dumps({"detail": f"request body larger than {self.max_bytes} bytes"}).encode()
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


class _BodyTooLarge(Exception):
    pass


CONSOLE_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)


def validation_detail(e: ValidationError) -> list:
    """Pydantic's error list for a 422, reduced to type, location and message: never the input,
    which is what was refused (often personal data) and could otherwise land in the caller's logs."""
    return clean_errors(e.errors(include_url=False, include_input=False))


def create_app(
    settings: Settings | None = None, witness_clients: dict | None = None, tsa_client=None
) -> FastAPI:
    settings = settings or Settings.from_env()
    engine = make_engine(settings.database_url)
    schema_action = ensure_schema(engine, LEDGER, auto_upgrade=settings.auto_migrate)
    if schema_action != "current":
        log.info("database schema %s (revision %s)", schema_action, current(engine, LEDGER))
    SessionLocal = sessionmaker(engine, expire_on_commit=False)
    store = KeyStore(settings.keys_dir, settings.signing_keys, dict(settings.org_signing_keys))
    keys = store.log  # signs checkpoints; each org's records are signed by store.for_org(slug)
    guarded = guard.is_installed(engine)
    if guarded is False:
        log.warning(
            "the append-only guard is missing from this database: run `verdictlog db upgrade` "
            "(records can still be checked, but the database won't refuse edits)"
        )
    checker = SelfChecker(
        SessionLocal,
        store,
        settings.self_check_interval_seconds,
        settings.alert_webhook_url,
        settings.alert_webhook_secret,
        settings.log_origin,
    )
    backend = settings.rate_limit_backend
    if backend == "auto":
        backend = "memory" if engine.dialect.name == "sqlite" else "database"
    limiter = (
        DatabaseRateLimiter(settings.rate_limit_per_minute, engine)
        if backend == "database"
        else RateLimiter(settings.rate_limit_per_minute)
    )

    tsa_urls = settings.timestamp_urls
    tsa_http = tsa_client or (httpx.Client(timeout=10) if tsa_urls else None)
    tsa_certs = None
    if tsa_urls:
        from . import timestamps

        timestamps.request(b"check")  # fail at start, not at the first checkpoint, if the extra is missing
        if settings.timestamp_roots:
            tsa_certs = timestamps.load_roots(settings.timestamp_roots)
    tsa_down_until: dict[str, float] = {}

    witness_http = witness_clients or {u: httpx.Client(base_url=u, timeout=10) for u in settings.witness_urls}
    witness_down_until: dict[str, float] = {}  # a witness that just failed is skipped briefly, not hammered
    pinned_witness_keys = {key_id_for(bytes.fromhex(k)): k for k in settings.witness_keys}
    learned_witness_keys: dict[str, dict[str, str]] = {}
    if witness_http and settings.log_origin == "localhost":
        log.warning(
            "VL_LOG_ORIGIN is 'localhost': set it to this deployment's public name so its checkpoints "
            "can't be confused with another deployment's at a shared witness"
        )

    def witness_keys_for(url: str, client, refresh: bool = False) -> dict[str, str]:
        """Keys a cosignature from `url` may be signed with: the pinned ones plus any the witness's signed
        key changes vouch for; with nothing pinned, the witness's own published keys."""
        if url not in learned_witness_keys or refresh:
            data = client.get("/v1/keys").json()
            if pinned_witness_keys:
                learned_witness_keys[url] = follow_rotations(pinned_witness_keys, data.get("rotations", []))[
                    0
                ]
            else:
                learned_witness_keys[url] = {
                    k["key_id"]: k["public_key"]
                    for k in data["keys"]
                    if key_id_for(bytes.fromhex(k["public_key"])) == k["key_id"]
                }
        return learned_witness_keys[url]

    def cosignature_problem(url: str, client, export: dict, cos) -> str | None:
        """Why a witness reply is not a valid cosignature of `export`, or None. Checked before storing,
        so a broken or hostile witness can't make the console show a cosignature that isn't real."""
        try:
            cb, b = cos["body"], export["body"]
            if cb.get("kind") != "cosignature" or cb.get("witness_key_id") != cos["key_id"]:
                return "not a cosignature"
            if (
                cb.get("checkpoint_hash") != hashlib.sha256(canonical_bytes(b)).hexdigest()
                or cb.get("tree_size") != b["tree_size"]
                or cb.get("root_hash") != b["root_hash"]
                or cb.get("origin") != f"{b['log_origin']}/{b['org']}/{b['stream']}"
            ):
                return "cosignature is for a different checkpoint"
            if not isinstance(cb.get("witnessed_at"), str) or not _TS.match(cb["witnessed_at"]):
                return "cosignature has a malformed witnessed_at"
            pub = witness_keys_for(url, client).get(cos["key_id"]) or witness_keys_for(
                url, client, refresh=True
            ).get(cos["key_id"])  # the witness may have rotated
            if not pub:
                return "cosignature key is not a known key of this witness"
            if not verify(pub, hashlib.sha256(canonical_bytes(cb)).digest(), cos["signature"]):
                return "cosignature signature invalid"
            return None
        except (KeyError, TypeError, ValueError, AttributeError) as e:
            return f"malformed cosignature ({type(e).__name__})"

    def witness_checkpoint(s: Session, st: Stream, cp, background: bool = False) -> None:
        """Ask every configured witness to cosign `cp`; record results. Never raises. In background runs a
        witness that failed in the last 30 seconds is skipped, so frequent checkpoints don't hammer it."""
        if not witness_http:
            return
        export = service.export_checkpoint(cp)
        export.pop("witness_status", None)
        got = 0
        for url, client in witness_http.items():
            if service.has_cosignature(s, cp, url):
                got += 1
                continue
            if background and witness_down_until.get(url, 0) > time.monotonic():
                continue
            old = service.last_witnessed_size(s, st, url)
            try:
                for _ in range(2):  # second try uses the size the witness reports
                    proof = (
                        []
                        if old in (0, cp.tree_size)
                        else [p.hex() for p in service.consistency_proof(s, st, old, cp.tree_size)]
                    )
                    r = client.post(
                        "/v1/add-checkpoint",
                        json={
                            "checkpoint": export,
                            "old_size": old,
                            "consistency_proof": proof,
                            "key_rotations": keys.rotations(),
                        },
                    )
                    if r.status_code == 409 and "witness_size" in r.json():
                        old = int(r.json()["witness_size"])
                        if old > cp.tree_size:
                            break
                        continue
                    break
                if r.status_code == 200:
                    cos = r.json()
                    problem = cosignature_problem(url, client, export, cos)
                    if problem:
                        log.error(
                            "witness %s sent an invalid cosignature for checkpoint %s: %s",
                            url,
                            cp.tree_size,
                            problem,
                        )
                        continue
                    service.add_cosignature(s, cp, url, cos)
                    got += 1
                else:
                    witness_down_until[url] = (
                        time.monotonic() + 30
                    )  # background runs wait before asking again
                    log.error(
                        "witness %s refused checkpoint %s: %s %s",
                        url,
                        cp.tree_size,
                        r.status_code,
                        r.text[:300],
                    )
            except Exception as e:  # noqa: BLE001 - one bad witness must not stop the others or the checkpointer
                witness_down_until[url] = time.monotonic() + 30
                log.warning("witness %s failed: %s: %s", url, type(e).__name__, e)
        cp.witness_status = f"cosigned {got}/{len(witness_http)}"
        s.commit()

    def timestamp_checkpoint(s: Session, cp, background: bool = False) -> None:
        """Get an RFC 3161 timestamp on `cp` from each configured TSA that hasn't given one. Never raises."""
        if not tsa_urls:
            return
        from . import timestamps

        done = service.timestamp_urls_done(s, cp)
        for url in tsa_urls:
            if url in done or (background and tsa_down_until.get(url, 0) > time.monotonic()):
                continue
            try:
                stamp = timestamps.fetch(tsa_http, url, cp.body_json.encode("utf-8"), tsa_certs)
                service.add_timestamp(s, cp, url, stamp.token, stamp.gen_time)
                s.commit()
            except Exception as e:  # noqa: BLE001 - a TSA being down must not stop checkpointing
                s.rollback()
                tsa_down_until[url] = time.monotonic() + 30
                log.warning("timestamp authority %s failed for checkpoint %s: %s", url, cp.tree_size, e)

    def checkpoint_all(background: bool = False) -> int:
        """Checkpoint every stream with new records, then (re)try witnesses on each latest checkpoint."""
        made = 0
        with SessionLocal() as s:
            for st in s.scalars(select(Stream)).all():
                try:
                    org = s.get(Org, st.org_id)
                    if org is None:  # the stream's org was removed
                        continue
                    cp = service.create_checkpoint(s, keys, org, st, settings.log_origin)
                    made += cp is not None
                    latest = cp or service.latest_checkpoint(s, st)
                    if (
                        latest
                        and witness_http
                        and not latest.witness_status.startswith(f"cosigned {len(witness_http)}/")
                    ):
                        witness_checkpoint(s, st, latest, background)
                    if latest and tsa_urls:
                        timestamp_checkpoint(s, latest, background)
                except Exception:  # keep checkpointing the other streams
                    s.rollback()
                    log.exception("checkpoint of stream %s failed", st.id)
        return made

    wake_checkpointer = {"fn": None}  # set while the background checkpointer runs

    def records_written() -> None:
        """New records: checkpoint them (and ask the witnesses) within checkpoint_delay_seconds,
        instead of waiting for the next interval."""
        fn = wake_checkpointer["fn"]
        if fn:
            fn()

    @contextlib.asynccontextmanager
    async def lifespan(app):
        tasks = []
        if settings.checkpoint_interval_seconds > 0:
            loop_ref, woken = asyncio.get_running_loop(), asyncio.Event()
            wake_checkpointer["fn"] = lambda: loop_ref.call_soon_threadsafe(woken.set)

            async def checkpoint_loop():
                while True:  # first run at start-up, so pending witness cosignatures don't wait an interval
                    try:
                        await asyncio.to_thread(checkpoint_all, True)
                    except Exception:  # keep the loop alive; errors are logged
                        log.exception("checkpoint run failed")
                    try:
                        await asyncio.wait_for(woken.wait(), timeout=settings.checkpoint_interval_seconds)
                        await asyncio.sleep(
                            max(0.0, settings.checkpoint_delay_seconds)
                        )  # gather a burst of writes
                    except asyncio.TimeoutError:
                        pass
                    woken.clear()

            tasks.append(asyncio.create_task(checkpoint_loop()))
        if settings.self_check_interval_seconds > 0:

            async def self_check_loop():
                while True:
                    try:
                        await asyncio.to_thread(checker.run)
                    except Exception:  # keep the loop alive; errors are logged
                        log.exception("self-check run failed")
                    await asyncio.sleep(settings.self_check_interval_seconds)

            tasks.append(asyncio.create_task(self_check_loop()))
        yield
        wake_checkpointer["fn"] = None
        for t in tasks:
            t.cancel()
        engine.dispose()

    docs: dict[str, Any] = (
        {} if settings.expose_docs else {"docs_url": None, "redoc_url": None, "openapi_url": None}
    )
    app = FastAPI(
        title="Verdictlog",
        version=__version__,
        lifespan=lifespan,
        description="Tamper-evident, independently verifiable records of AI decisions.",
        **docs,
    )
    quiet_validation_errors(app)
    app.state.checkpoint_all = checkpoint_all
    app.state.self_checker = checker
    app.state.keys = keys  # the signing key ring (tests rotate it in place)
    app.state.key_store = store

    @app.middleware("http")
    async def request_id(request: Request, call_next):
        rid = request.headers.get("x-request-id") or uuid.uuid4().hex
        response = await call_next(request)
        response.headers["X-Request-ID"] = rid
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.url.path.startswith("/console"):
            response.headers["Content-Security-Policy"] = CONSOLE_CSP
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Cache-Control"] = "no-store"
        return response

    app.add_middleware(BodyLimitMiddleware, max_bytes=settings.max_body_bytes)
    if settings.cors_origins:
        # Read-only and bearer-key only (no cookies), so another origin learns nothing without the key.
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(settings.cors_origins),
            allow_methods=["GET"],
            allow_headers=["Authorization"],
            allow_credentials=False,
        )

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

    def auth_key(scope: str):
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
            return org, key

        return dep

    def auth(scope: str):
        inner = auth_key(scope)

        def dep(found=Depends(inner)):
            return found[0]

        return dep

    def require_admin_for(key, events: list) -> None:
        types = {e.get("type") for e in events if isinstance(e, dict)}
        if types & service.ADMIN_EVENT_TYPES and "reviewers:admin" not in key.scopes:
            raise HTTPException(
                403, "recording reviewer enrolment or credential checks needs scope 'reviewers:admin'"
            )

    def stream_info(st: Stream) -> dict:
        return {
            "name": st.name,
            "profile": st.profile,
            "size": st.head_seq,
            "head_hash": st.head_hash,
            "created_at": service.rfc3339(st.created_at),
        }

    def append_or_422(s, org, name, events, ikeys):
        try:
            return service.append(s, store.for_org(org.slug), org, name, events, ikeys)
        except ValidationError as e:
            raise HTTPException(422, validation_detail(e)) from None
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
        """Liveness, plus the self-check verdict (ok, failed or unchecked) for monitoring to alert on."""
        return {"ok": True, "version": __version__, "integrity": checker.overall()}

    @app.get("/v1/keys")
    def public_keys(authorization: str | None = Header(None), s: Session = Depends(get_session)):
        """The log's keys. With an API key, also the caller's org's own signing keys, if it has them."""
        out = {"keys": keys.public_keys(), "rotations": keys.rotations()}
        if authorization:
            found = service.authenticate(s, authorization.removeprefix("Bearer ").strip())
            if not found:
                raise HTTPException(401, "missing or invalid API key", headers={"WWW-Authenticate": "Bearer"})
            ring = store.org_ring(found[0].slug)
            if ring:
                out["keys"] = [*out["keys"], *({**k, "org": found[0].slug} for k in ring.public_keys())]
                out["org_rotations"] = ring.rotations()
        return out

    @app.get("/v1/profiles")
    def profiles():
        return {
            "profiles": [
                dict(describe(p), outcomes=sorted(p.outcomes) if p.outcomes else None)
                for p in PROFILES.values()
            ]
        }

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
        return {
            "streams": [stream_info(st) for st in s.scalars(select(Stream).where(Stream.org_id == org.id))]
        }

    @app.get("/v1/streams/{name}")
    def get_stream(name: str, org=Depends(auth("records:read")), s: Session = Depends(get_session)):
        return stream_info(service.get_stream(s, org, name))

    # ---------- events ----------
    @app.post("/v1/streams/{name}/events/prepare")
    def prepare_event(
        name: str, event: dict, org=Depends(auth("events:write")), s: Session = Depends(get_session)
    ):
        """Validate an event without recording it. Returns it exactly as it would be stored, plus the
        WebAuthn challenge a reviewer's passkey must sign (base64url SHA-256 of the signing bytes)."""
        st = service.get_stream(s, org, name)
        body = {k: v for k, v in event.items() if k != "attestation"}
        try:
            ev = service.validate_event(st, body, org.slug)
        except ValidationError as e:
            raise HTTPException(422, validation_detail(e)) from None
        except ValueError as e:
            raise HTTPException(422, str(e)) from None
        payload = ev.payload()
        return {
            "event": payload,
            "org": org.slug,
            "stream": st.name,
            "challenge": b64url_encode(review_challenge(payload, org.slug, st.name)),
            "signing_input": review_signing_bytes(payload, org.slug, st.name).decode("utf-8"),
        }

    @app.post("/v1/streams/{name}/events")
    def post_event(
        name: str,
        event: dict,
        idempotency_key: str | None = Header(None, max_length=128),
        found=Depends(auth_key("events:write")),
        s: Session = Depends(get_session),
    ):
        org, key = found
        require_admin_for(key, [event])
        [(rec, created)] = append_or_422(s, org, name, [event], [idempotency_key])
        if created:
            records_written()
        return JSONResponse(service.export_record(rec), status_code=201 if created else 200)

    @app.post("/v1/streams/{name}/events/batch", status_code=201)
    def post_batch(
        name: str, body: BatchIn, found=Depends(auth_key("events:write")), s: Session = Depends(get_session)
    ):
        org, key = found
        require_admin_for(key, [i.event for i in body.events])
        if len(body.events) > settings.max_batch:
            raise HTTPException(413, f"at most {settings.max_batch} events per batch")
        res = append_or_422(
            s, org, name, [i.event for i in body.events], [i.idempotency_key for i in body.events]
        )
        if any(c for _, c in res):
            records_written()
        return {"records": [dict(service.export_record(r), created=c) for r, c in res]}

    @app.get("/v1/streams/{name}/records")
    def get_records(
        name: str,
        after: int = Query(0, ge=0, le=MAX_INT),
        limit: int = Query(1000, ge=1, le=5000),
        org=Depends(auth("records:read")),
        s: Session = Depends(get_session),
    ):
        st = service.get_stream(s, org, name)
        rows = service.list_records(s, st, after, limit)
        nxt = rows[-1].seq if len(rows) == limit else None
        return {"stream": st.name, "records": [service.export_record(r) for r in rows], "next_after": nxt}

    @app.get("/v1/streams/{name}/records/{seq}")
    def get_record(
        name: str,
        seq: int = FPath(..., ge=1, le=MAX_INT),
        org=Depends(auth("records:read")),
        s: Session = Depends(get_session),
    ):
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
        timestamp_checkpoint(s, cp)
        return JSONResponse(service.export_checkpoint(cp, s), status_code=201 if created else 200)

    @app.get("/v1/streams/{name}/checkpoints/latest")
    def get_latest_checkpoint(
        name: str, org=Depends(auth("records:read")), s: Session = Depends(get_session)
    ):
        cp = service.latest_checkpoint(s, service.get_stream(s, org, name))
        if not cp:
            raise HTTPException(404, "no checkpoint yet")
        return service.export_checkpoint(cp, s)

    @app.get("/v1/streams/{name}/proofs/inclusion")
    def get_inclusion(
        name: str,
        seq: int = Query(..., ge=1, le=MAX_INT),
        tree_size: int | None = Query(None, ge=1, le=MAX_INT),
        org=Depends(auth("records:read")),
        s: Session = Depends(get_session),
    ):
        return service.inclusion(s, service.get_stream(s, org, name), seq, tree_size)

    @app.get("/v1/streams/{name}/proofs/consistency")
    def get_consistency(
        name: str,
        old: int = Query(..., ge=1, le=MAX_INT),
        new: int = Query(..., ge=1, le=MAX_INT),
        org=Depends(auth("records:read")),
        s: Session = Depends(get_session),
    ):
        try:
            return service.consistency(s, service.get_stream(s, org, name), old, new)
        except ValueError as e:
            raise HTTPException(422, str(e)) from None

    # ---------- self-check ----------
    def integrity_body(org) -> dict:
        return {
            "self_check_interval_seconds": settings.self_check_interval_seconds,
            "append_only_guard": guard.is_installed(engine),
            "streams": checker.for_org(org.slug),
        }

    @app.get("/v1/integrity")
    def get_integrity(org=Depends(auth("records:read"))):
        """The latest self-check of each of this org's streams."""
        return integrity_body(org)

    @app.post("/v1/integrity/check")
    def run_integrity_check(org=Depends(auth("records:read"))):
        """Re-verify this org's streams now (alerts fire as they would on the schedule)."""
        checker.run(org_id=org.id)
        return integrity_body(org)

    # ---------- report ----------
    @app.get("/v1/streams/{name}/report")
    def get_report(name: str, org=Depends(auth("records:read")), s: Session = Depends(get_session)):
        st = service.get_stream(s, org, name)
        rows = service.list_records(s, st, 0, 10**9)
        ok, n, err = verify_stream_records(rows, store)
        items = [
            {
                "seq": r.seq,
                "received_at": json.loads(r.entry_json)["received_at"],
                "org": org.slug,
                "stream": st.name,
                "event": json.loads(r.entry_json)["event"],
            }
            for r in rows[:n]
        ]
        report = summarize(PROFILES[st.profile], items)
        cp = service.latest_checkpoint(s, st)
        report.update(
            stream=st.name,
            verified=ok,
            records_verified=n,
            records_total=len(rows),
            error=err,
            checkpoint=service.export_checkpoint(cp, s) if cp else None,
        )
        body = {"v": 1, "kind": "report", "generated_at": service.rfc3339(service.utcnow()), "report": report}
        kid, sig = keys.sign(hashlib.sha256(canonical_bytes(body)).digest())
        return {"body": body, "key_id": kid, "signature": sig}

    return app


def get_app() -> FastAPI:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    return create_app()
