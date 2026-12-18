"""Validation errors that never repeat what the caller sent.

FastAPI's default 422 response echoes the rejected input. For Verdictlog that input is
exactly what was refused, often because it held personal data, so echoing it would copy
a patient's name into the caller's logs, proxies and error trackers. Only the error type,
the field's location and the message are returned.
"""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse


def clean_errors(errors) -> list[dict]:
    """Keep only each error's type, location and message."""
    return [
        {
            "type": str(e.get("type", "")),
            "loc": [p if isinstance(p, (str, int)) else str(p) for p in e.get("loc", ())],
            "msg": str(e.get("msg", "")),
        }
        for e in errors
    ]


def quiet_validation_errors(app: FastAPI) -> None:
    @app.exception_handler(RequestValidationError)
    async def _handler(request: Request, exc: RequestValidationError):
        return JSONResponse(status_code=422, content={"detail": clean_errors(exc.errors())})
