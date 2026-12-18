"""Record LangChain / LangGraph agent activity in Verdictlog.

    from verdictlog.client import Verdictlog, Fingerprinter
    from verdictlog.integrations.langchain import VerdictlogCallbackHandler

    handler = VerdictlogCallbackHandler(
        Verdictlog(api_key=..., base_url=...), stream="support-agent",
        agent_id="support-agent", fingerprinter=Fingerprinter(secret),
    )
    agent.invoke({"messages": [...]}, config={"callbacks": [handler]})

Every tool call is logged as `action.requested` before it runs and
`action.executed` after; every model call is logged with its model name.
All events of one top-level invocation share a subject (the root run id,
or the `subject` you pass), so one session reads as one timeline.

With fail_closed=True a tool does not run if its request can't be recorded.

Requires: pip install "verdictlog[langchain]"
"""

from __future__ import annotations

import threading
import time
from typing import Any
from uuid import UUID

try:
    from langchain_core.callbacks import BaseCallbackHandler
except ImportError as e:  # pragma: no cover
    raise ImportError('install the LangChain extra: pip install "verdictlog[langchain]"') from e

from ..client import Fingerprinter, Verdictlog
from ._recorder import Recorder, RecordingError

__all__ = ["RecordingError", "VerdictlogCallbackHandler"]


def _model_name(serialized: dict | None, metadata: dict | None, kwargs: dict) -> str | None:
    md = metadata or {}
    params = kwargs.get("invocation_params") or {}
    for v in (
        md.get("ls_model_name"),
        params.get("model"),
        params.get("model_name"),
        ((serialized or {}).get("kwargs") or {}).get("model"),
        ((serialized or {}).get("kwargs") or {}).get("model_name"),
    ):
        if v:
            return str(v)
    return None


def _text(value: Any) -> str:
    """A stable text form of prompts and outputs, for fingerprinting only."""
    if hasattr(value, "generations"):  # LLMResult
        return "\n".join(
            getattr(g, "text", "") or str(getattr(g, "message", "")) for gs in value.generations for g in gs
        )
    if isinstance(value, list):
        return "\n".join(_text(v) for v in value)
    if hasattr(value, "content"):
        return f"{getattr(value, 'type', '')}:{value.content}"
    return str(value)


class VerdictlogCallbackHandler(BaseCallbackHandler):
    def __init__(
        self,
        client: Verdictlog,
        stream: str,
        *,
        agent_id: str = "langchain-agent",
        subject: str | None = None,
        fingerprinter: Fingerprinter | None = None,
        record_model_calls: bool = True,
        fail_closed: bool = False,
        model: str | None = None,
        model_version: str | None = None,
        model_digest: str | None = None,
    ):
        super().__init__()
        self.recorder = Recorder(
            client=client,
            stream=stream,
            agent_id=agent_id,
            model=model,
            model_version=model_version,
            model_digest=model_digest,
            fingerprinter=fingerprinter,
            fail_closed=fail_closed,
        )
        self.subject = subject
        self.record_model_calls = record_model_calls
        # LangChain only propagates a handler's exception (and so stops the tool) when raise_error is set.
        self.raise_error = fail_closed
        self._lock = threading.Lock()
        self._parents: dict[UUID, UUID | None] = {}
        self._runs: dict[UUID, dict] = {}
        self._last_model: str | None = model

    # -- bookkeeping -----------------------------------------------------------
    def _root(self, run_id: UUID) -> UUID:
        root, seen = run_id, set()
        while (parent := self._parents.get(root)) is not None and root not in seen:
            seen.add(root)
            root = parent
        return root

    def _track(self, run_id: UUID, parent_run_id: UUID | None) -> str:
        with self._lock:
            self._parents.setdefault(run_id, parent_run_id)
            return self.subject or f"run:{self._root(run_id)}"

    def _pop(self, run_id: UUID) -> dict | None:
        with self._lock:
            return self._runs.pop(run_id, None)

    def on_chain_start(self, serialized, inputs, *, run_id, parent_run_id=None, **kwargs):
        self._track(run_id, parent_run_id)

    def on_chain_end(self, outputs, *, run_id, parent_run_id=None, **kwargs):
        if parent_run_id is None:  # a top-level run finished: forget its tree
            with self._lock:
                self._parents = {k: v for k, v in self._parents.items() if self._root(k) != run_id}

    # -- model calls -----------------------------------------------------------
    def _model_start(self, serialized, prompt, run_id, parent_run_id, metadata, kwargs):
        subject = self._track(run_id, parent_run_id)
        model = _model_name(serialized, metadata, kwargs) or self.recorder.model
        if model:
            self._last_model = model
        with self._lock:
            self._runs[run_id] = {"subject": subject, "model": model, "prompt": prompt, "t": time.monotonic()}

    def on_chat_model_start(
        self, serialized, messages, *, run_id, parent_run_id=None, tags=None, metadata=None, **kwargs
    ):
        self._model_start(serialized, _text(messages), run_id, parent_run_id, metadata, kwargs)

    def on_llm_start(
        self, serialized, prompts, *, run_id, parent_run_id=None, tags=None, metadata=None, **kwargs
    ):
        self._model_start(serialized, "\n".join(prompts), run_id, parent_run_id, metadata, kwargs)

    def on_llm_end(self, response, *, run_id, parent_run_id=None, **kwargs):
        run = self._pop(run_id)
        if run and self.record_model_calls:
            self.recorder.model_call(run["subject"], run["model"], run["prompt"], _text(response), run["t"])

    def on_llm_error(self, error, *, run_id, parent_run_id=None, **kwargs):
        run = self._pop(run_id)
        if run and self.record_model_calls:
            self.recorder.model_call(run["subject"], run["model"], run["prompt"], None, run["t"], error=error)

    # -- tool calls ------------------------------------------------------------
    def on_tool_start(
        self,
        serialized,
        input_str,
        *,
        run_id,
        parent_run_id=None,
        tags=None,
        metadata=None,
        inputs=None,
        **kwargs,
    ):
        subject = self._track(run_id, parent_run_id)
        tool = (serialized or {}).get("name") or kwargs.get("name") or "tool"
        args = inputs if inputs is not None else input_str
        started = self.recorder.requested(subject, tool, args, model=self._last_model)
        with self._lock:
            self._runs[run_id] = {"subject": subject, "tool": tool, "t": started}

    def on_tool_end(self, output, *, run_id, parent_run_id=None, **kwargs):
        run = self._pop(run_id)
        if run:
            self.recorder.executed(run["subject"], run["tool"], run["t"], result=_text(output))

    def on_tool_error(self, error, *, run_id, parent_run_id=None, **kwargs):
        run = self._pop(run_id)
        if run:
            self.recorder.executed(run["subject"], run["tool"], run["t"], error=error)
