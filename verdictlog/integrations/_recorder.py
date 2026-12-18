"""Shared logic for the integrations: turn a tool call into Verdictlog events.

Each tool call becomes two events on the same subject (one agent session):

1. `action.requested`, logged *before* the tool runs, by the AI actor.
2. `action.executed`, logged after it returns, with outcome `ok` or `error`.

Arguments and results never leave your systems: they are recorded as keyed
fingerprints (HMAC-SHA256 with a secret only you hold) when a fingerprint
secret is configured, and left out otherwise.
"""

from __future__ import annotations

import logging
import re
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

from ..client import Fingerprinter, Verdictlog
from ..weights import normalize_digest

log = logging.getLogger("verdictlog.integrations")

_REF_BAD = re.compile(r"[^A-Za-z0-9._:/@-]")
_SHORT_MAX = 80
_ATTR_MAX = 200


class RecordingError(RuntimeError):
    """Raised when an event could not be recorded and fail_closed is on."""


def safe_ref(value: str, fallback: str = "unknown") -> str:
    """Make a string usable as a subject or actor id."""
    out = _REF_BAD.sub("-", str(value or ""))[:128].strip("-")
    return out or fallback


def safe_short(value, fallback: str = "unspecified") -> str:
    text = " ".join(str(value or "").split())[:_SHORT_MAX]
    return text or fallback


def safe_attr(value) -> str:
    return " ".join(str(value).split())[:_ATTR_MAX]


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@dataclass
class Recorder:
    """Builds and sends action events. Shared by the LangChain and MCP plug-ins.

    fail_closed: if True, a failure to record raises RecordingError, so the
    caller can refuse to run the tool. If False, the failure is logged as a
    warning and the agent carries on.
    """

    client: Verdictlog
    stream: str
    agent_id: str = "agent"
    model: str | None = None
    model_version: str | None = None
    fingerprinter: Fingerprinter | None = None
    fail_closed: bool = False
    extra_attrs: dict[str, str] = field(default_factory=dict)
    model_digest: str | None = None  # "sha256:..." of the weights behind `model` (verdictlog.weights)

    def __post_init__(self):
        if self.model_digest is not None:
            self.model_digest = normalize_digest(self.model_digest)

    def ai_actor(self, model: str | None = None, model_version: str | None = None) -> dict:
        actor = {
            "type": "ai",
            "id": safe_ref(self.agent_id, "agent"),
            "model": safe_short(model or self.model),
            "model_version": safe_short(model_version or self.model_version),
        }
        # The digest belongs to the configured model: a call naming another model doesn't get it.
        if self.model_digest and model in (None, self.model) and model_version in (None, self.model_version):
            actor["model_digest"] = self.model_digest
        return actor

    def _evidence(self, **values) -> dict:
        if not self.fingerprinter:
            return {}
        return {k: self.fingerprinter.digest(v) for k, v in values.items() if v is not None}

    def _attrs(self, **values) -> dict:
        merged = {**self.extra_attrs, **{k: v for k, v in values.items() if v is not None}}
        return {k: safe_attr(v) for k, v in merged.items()}

    def send(self, event: dict) -> dict | None:
        event = {**event, "occurred_at": event.get("occurred_at") or now_iso()}
        try:
            return self.client.log(self.stream, event, idempotency_key=uuid.uuid4().hex)
        except Exception as e:  # network down, ledger refused the event, ...
            if self.fail_closed:
                raise RecordingError(f"Verdictlog could not record {event['type']}: {e}") from e
            log.warning("Verdictlog could not record %s: %s", event["type"], e)
            return None

    def requested(
        self, subject: str, tool: str, arguments=None, *, model=None, model_version=None, **attrs
    ) -> float:
        """Log the request; returns a start time to pass to executed()."""
        self.send(
            {
                "type": "action.requested",
                "subject": safe_ref(subject, "session"),
                "actor": self.ai_actor(model, model_version),
                "evidence": self._evidence(arguments=arguments),
                "attrs": self._attrs(tool=tool, **attrs),
            }
        )
        return time.monotonic()

    def executed(
        self,
        subject: str,
        tool: str,
        started: float,
        *,
        result=None,
        error: BaseException | str | None = None,
        actor_id: str | None = None,
        **attrs,
    ) -> None:
        self.send(
            {
                "type": "action.executed",
                "subject": safe_ref(subject, "session"),
                "actor": {"type": "system", "id": safe_ref(actor_id or tool, "tool")},
                "outcome": "error" if error is not None else "ok",
                "duration_ms": max(0, int((time.monotonic() - started) * 1000)),
                "evidence": self._evidence(result=result if error is None else None),
                "attrs": self._attrs(
                    tool=tool,
                    error_type=type(error).__name__ if isinstance(error, BaseException) else None,
                    **attrs,
                ),
            }
        )

    def model_call(
        self,
        subject: str,
        model: str | None,
        prompt,
        response,
        started: float,
        *,
        error: BaseException | None = None,
        **attrs,
    ) -> None:
        """Record one LLM call (prompt and response as fingerprints only)."""
        self.send(
            {
                "type": "action.executed",
                "subject": safe_ref(subject, "session"),
                "actor": self.ai_actor(model),
                "outcome": "error" if error is not None else "ok",
                "duration_ms": max(0, int((time.monotonic() - started) * 1000)),
                "evidence": self._evidence(prompt=prompt, response=response if error is None else None),
                "attrs": self._attrs(kind="llm_call", **attrs),
            }
        )
