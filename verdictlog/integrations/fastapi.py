"""FastAPI / Starlette middleware that records selected HTTP calls in Verdictlog.

Use this when an agent (or internal service) hits your own APIs and you want
those calls on the same tamper-evident timeline as model/tool events.

    from fastapi import FastAPI
    from verdictlog.client import Verdictlog, Fingerprinter
    from verdictlog.integrations.fastapi import VerdictlogMiddleware

    app = FastAPI()
    app.add_middleware(
        VerdictlogMiddleware,
        client=Verdictlog(api_key=..., base_url=...),
        stream="api-actions",
        agent_id="pa-api",
        paths=["/v1/decisions", "/v1/tools/"],  # prefix match
        fingerprinter=Fingerprinter(secret),
        fail_closed=False,
    )

Request/response bodies are fingerprinted when a Fingerprinter is set; they
are never stored in clear text. Subject comes from header `X-Verdictlog-Subject`
or query `vl_subject`, else a per-request id.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterable, Sequence

from ..client import Fingerprinter, Verdictlog
from ._recorder import Recorder, RecordingError, safe_ref

__all__ = ["RecordingError", "VerdictlogMiddleware"]

try:
    from starlette.middleware.base import BaseHTTPMiddleware
    from starlette.requests import Request
    from starlette.responses import Response
except ImportError as e:  # pragma: no cover
    raise ImportError("FastAPI/Starlette is required for verdictlog.integrations.fastapi") from e


class VerdictlogMiddleware(BaseHTTPMiddleware):
    def __init__(
        self,
        app,
        *,
        client: Verdictlog,
        stream: str,
        paths: Sequence[str],
        agent_id: str = "api",
        fingerprinter: Fingerprinter | None = None,
        fail_closed: bool = False,
        model: str | None = "api",
        model_version: str | None = "1",
        methods: Iterable[str] | None = None,
        subject_header: str = "x-verdictlog-subject",
    ):
        super().__init__(app)
        self.paths = tuple(paths)
        self.methods = {m.upper() for m in (methods or ("POST", "PUT", "PATCH", "DELETE"))}
        self.subject_header = subject_header.lower()
        self.recorder = Recorder(
            client=client,
            stream=stream,
            agent_id=agent_id,
            model=model,
            model_version=model_version,
            fingerprinter=fingerprinter,
            fail_closed=fail_closed,
            extra_attrs={"framework": "fastapi"},
        )

    def _match(self, path: str, method: str) -> bool:
        if method.upper() not in self.methods:
            return False
        return any(path == p or path.startswith(p) for p in self.paths)

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        if not self._match(request.url.path, request.method):
            return await call_next(request)

        subject = (
            request.headers.get(self.subject_header)
            or request.query_params.get("vl_subject")
            or f"http:{uuid.uuid4().hex[:12]}"
        )
        subject = safe_ref(subject, "http")
        body = await request.body()

        # Re-inject body so downstream can read it.
        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        request = Request(request.scope, receive)

        tool = f"{request.method}:{request.url.path}"
        started = self.recorder.requested(
            subject,
            tool,
            body.decode("utf-8", errors="replace") if body else "",
            path=request.url.path,
            method=request.method,
        )
        try:
            response = await call_next(request)
        except Exception as e:
            self.recorder.executed(subject, tool, started, error=e, path=request.url.path)
            raise
        # Read body for fingerprint when possible (buffered responses).
        result_meta = f"status:{response.status_code}"
        err = None if response.status_code < 400 else f"HTTP {response.status_code}"
        self.recorder.executed(
            subject,
            tool,
            started,
            result=result_meta if err is None else None,
            error=err,
            path=request.url.path,
            status=str(response.status_code),
        )
        return response
