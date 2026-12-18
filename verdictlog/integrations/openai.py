"""Record OpenAI Chat Completions (and tool calls) in Verdictlog.

    from openai import OpenAI
    from verdictlog.client import Verdictlog, Fingerprinter
    from verdictlog.integrations.openai import VerdictlogOpenAI

    raw = OpenAI()
    vl = VerdictlogOpenAI(
        raw, Verdictlog(api_key=..., base_url=...),
        stream="support-agent", agent_id="support-bot",
        fingerprinter=Fingerprinter(secret), fail_closed=True,
    )
    resp = vl.chat.completions.create(
        model="gpt-4.1-mini",
        messages=[{"role": "user", "content": "Refund order A1"}],
        tools=[...],
        subject="case-8812",   # optional; default is a new session id
    )

Every completion is logged as an LLM `action.executed`. When the model
requests tools, each tool name is logged as `action.requested` before your
code runs it; call `vl.tool_executed(...)` after the tool returns (or use
`vl.run_tools(resp, handlers)`).

Requires the `openai` package (`pip install openai`). Verdictlog does not
pin it — use whatever version your app already depends on.
"""

from __future__ import annotations

import contextlib
import json
import time
import uuid
from collections.abc import Callable
from typing import Any

from ..client import Fingerprinter, Verdictlog
from ._recorder import Recorder, RecordingError, safe_ref

__all__ = ["RecordingError", "VerdictlogOpenAI"]


def _messages_text(messages) -> str:
    parts = []
    for m in messages or []:
        if isinstance(m, dict):
            role, content = m.get("role", ""), m.get("content", "")
        else:
            role = getattr(m, "role", "")
            content = getattr(m, "content", "")
        parts.append(f"{role}:{content}")
    return "\n".join(parts)


def _response_text(resp) -> str:
    try:
        choice = resp.choices[0]
        msg = choice.message
        content = getattr(msg, "content", None) or ""
        tools = getattr(msg, "tool_calls", None) or []
        if tools:
            bits = []
            for t in tools:
                fn = getattr(t, "function", t)
                name = getattr(fn, "name", None) or (fn.get("name") if isinstance(fn, dict) else "tool")
                args = getattr(fn, "arguments", None) or (fn.get("arguments") if isinstance(fn, dict) else "")
                bits.append(f"{name}({args})")
            return content + ("\n" if content else "") + "\n".join(bits)
        return str(content)
    except Exception:  # noqa: BLE001 - an unexpected response shape is recorded as plain text
        return str(resp)


class _CompletionsProxy:
    def __init__(self, parent: VerdictlogOpenAI):
        self._parent = parent

    def create(self, *args, subject: str | None = None, **kwargs):
        return self._parent._create_completion(*args, subject=subject, **kwargs)


class _ChatProxy:
    def __init__(self, parent: VerdictlogOpenAI):
        self.completions = _CompletionsProxy(parent)


class VerdictlogOpenAI:
    """Thin wrapper around an OpenAI client that records every completion."""

    def __init__(
        self,
        client: Any,
        vl: Verdictlog,
        stream: str,
        *,
        agent_id: str = "openai-agent",
        subject: str | None = None,
        fingerprinter: Fingerprinter | None = None,
        record_model_calls: bool = True,
        fail_closed: bool = False,
        model: str | None = None,
        model_version: str | None = None,
        model_digest: str | None = None,
    ):
        self._client = client
        self.subject = subject
        self.record_model_calls = record_model_calls
        self.recorder = Recorder(
            client=vl,
            stream=stream,
            agent_id=agent_id,
            model=model,
            model_version=model_version,
            model_digest=model_digest,
            fingerprinter=fingerprinter,
            fail_closed=fail_closed,
        )
        self.chat = _ChatProxy(self)
        # Pass-through for anything else (embeddings, etc.)
        self._passthrough = client

    def __getattr__(self, name: str):
        return getattr(self._passthrough, name)

    def _session(self, subject: str | None) -> str:
        return safe_ref(subject or self.subject or f"session:{uuid.uuid4().hex[:12]}", "session")

    def _create_completion(self, *args, subject: str | None = None, **kwargs):
        # OpenAI SDK uses keyword-only style; tolerate both.
        model = kwargs.get("model") or self.recorder.model
        messages = kwargs.get("messages") or (args[0] if args else [])
        session = self._session(subject)
        started = time.monotonic()
        try:
            resp = self._client.chat.completions.create(*args, **dict(kwargs.items()))
        except Exception as e:
            if self.record_model_calls:
                self.recorder.model_call(session, model, _messages_text(messages), None, started, error=e)
            raise
        if self.record_model_calls:
            self.recorder.model_call(session, model, _messages_text(messages), _response_text(resp), started)

        # Log each requested tool call as action.requested (before your code runs them).
        # Only an unexpected response shape is tolerated here: a RecordingError from a
        # fail-closed recorder must reach the caller, so the tool is never run unrecorded.
        try:
            tool_calls = list(getattr(resp.choices[0].message, "tool_calls", None) or [])
        except (AttributeError, IndexError, TypeError):
            tool_calls = []
        for t in tool_calls:
            fn = getattr(t, "function", t)
            name = getattr(fn, "name", None) or "tool"
            args_raw = getattr(fn, "arguments", None) or "{}"
            try:
                parsed = json.loads(args_raw) if isinstance(args_raw, str) else args_raw
            except json.JSONDecodeError:
                parsed = args_raw
            self.recorder.requested(
                session, name, parsed, model=model, tool_call_id=getattr(t, "id", None) or ""
            )
        # Attach the session id so callers can pass it to tool_executed / run_tools.
        with contextlib.suppress(Exception):
            resp._verdictlog_subject = session
        return resp

    def tool_executed(
        self,
        subject: str,
        tool: str,
        started: float,
        *,
        result=None,
        error: BaseException | str | None = None,
        **attrs,
    ) -> None:
        """Log `action.executed` after you run a tool the model requested."""
        self.recorder.executed(subject, tool, started, result=result, error=error, **attrs)

    def run_tools(
        self, response: Any, handlers: dict[str, Callable[..., Any]], *, subject: str | None = None
    ) -> list[dict]:
        """Run tool handlers for each tool_call on the response; record request+result.

        `handlers` maps tool name → callable(**kwargs) or callable(arguments_dict).
        Returns OpenAI-style tool result messages you can append to the next turn.
        """
        session = subject or getattr(response, "_verdictlog_subject", None) or self._session(None)
        out: list[dict] = []
        msg = response.choices[0].message
        for t in getattr(msg, "tool_calls", None) or []:
            fn = getattr(t, "function", t)
            name = getattr(fn, "name", None) or "tool"
            args_raw = getattr(fn, "arguments", None) or "{}"
            try:
                parsed = json.loads(args_raw) if isinstance(args_raw, str) else (args_raw or {})
            except json.JSONDecodeError:
                parsed = {"_raw": args_raw}
            if not isinstance(parsed, dict):
                parsed = {"value": parsed}
            handler = handlers.get(name)
            started = time.monotonic()
            # requested() was already logged in create(); still safe to time execution here.
            try:
                if handler is None:
                    raise KeyError(f"no handler for tool {name!r}")
                try:
                    result = handler(**parsed)
                except TypeError:
                    result = handler(parsed)
            except Exception as e:
                self.recorder.executed(session, name, started, error=e)
                raise
            self.recorder.executed(session, name, started, result=result)
            out.append(
                {
                    "role": "tool",
                    "tool_call_id": getattr(t, "id", ""),
                    "content": result if isinstance(result, str) else json.dumps(result),
                }
            )
        return out
