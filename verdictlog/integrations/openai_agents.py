"""Record OpenAI Agents SDK runs in Verdictlog via RunHooks.

    from agents import Agent, Runner
    from verdictlog.client import Verdictlog, Fingerprinter
    from verdictlog.integrations.openai_agents import VerdictlogRunHooks

    hooks = VerdictlogRunHooks(
        Verdictlog(api_key=..., base_url=...),
        stream="support-agent", agent_id="triage",
        fingerprinter=Fingerprinter(secret), subject="case-8812",
        fail_closed=True,
    )
    result = await Runner.run(agent, "Refund order A1", hooks=hooks)

Hooks cover local tools (`on_tool_start` / `on_tool_end`) and LLM calls
(`on_llm_start` / `on_llm_end`). Hosted OpenAI tools are not visible to
local hooks — the Agents SDK limitation, not Verdictlog's.

Requires: `pip install openai-agents` (or `pip install "verdictlog[agents]"`).
"""

from __future__ import annotations

import contextlib
import json
import time
import uuid
from typing import Any

from ..client import Fingerprinter, Verdictlog
from ._recorder import Recorder, RecordingError, safe_ref, safe_short

__all__ = ["RecordingError", "VerdictlogRunHooks"]

try:
    from agents.lifecycle import RunHooksBase
except ImportError:  # pragma: no cover - exercised only when the extra is missing
    try:
        from agents import RunHooks as RunHooksBase  # older layout
    except ImportError:
        RunHooksBase = object


def _tool_name(tool: Any, context: Any = None) -> str:
    for src in (context, tool):
        for attr in ("tool_name", "name"):
            v = getattr(src, attr, None)
            if v:
                return str(v)
    return "tool"


def _tool_args(context: Any) -> Any:
    raw = getattr(context, "tool_arguments", None)
    if raw is None:
        return None
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return raw


def _model_name(agent: Any) -> str | None:
    model = getattr(agent, "model", None)
    if model is None:
        return None
    return safe_short(getattr(model, "model", None) or model)


class VerdictlogRunHooks(RunHooksBase):
    """OpenAI Agents SDK RunHooks that append Verdictlog action events."""

    def __init__(
        self,
        client: Verdictlog,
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
        with contextlib.suppress(TypeError):
            super().__init__()
        self.subject = subject or f"run:{uuid.uuid4().hex[:12]}"
        self.record_model_calls = record_model_calls
        self.recorder = Recorder(
            client=client,
            stream=stream,
            agent_id=agent_id,
            model=model,
            model_version=model_version,
            model_digest=model_digest,
            fingerprinter=fingerprinter,
            fail_closed=fail_closed,
            extra_attrs={"framework": "openai-agents"},
        )
        self._tools: dict[str, dict] = {}
        self._llms: dict[int, dict] = {}
        self._last_llm_key: int | None = None  # used when the context refuses our attribute
        self._llm_seq = 0

    def _subj(self) -> str:
        return safe_ref(self.subject, "run")

    async def on_tool_start(self, context, agent, tool) -> None:
        name = _tool_name(tool, context)
        call_id = str(getattr(context, "tool_call_id", None) or uuid.uuid4().hex)
        started = self.recorder.requested(
            self._subj(),
            name,
            _tool_args(context),
            model=_model_name(agent) or self.recorder.model,
            tool_call_id=call_id,
        )
        self._tools[call_id] = {"tool": name, "t": started}

    async def on_tool_end(self, context, agent, tool, result) -> None:
        call_id = str(getattr(context, "tool_call_id", None) or "")
        run = self._tools.pop(call_id, None)
        name = (run or {}).get("tool") or _tool_name(tool, context)
        started = (run or {}).get("t") or time.monotonic()
        self.recorder.executed(self._subj(), name, started, result=result, tool_call_id=call_id or None)

    async def on_llm_start(self, context, agent, system_prompt, input_items) -> None:
        if not self.record_model_calls:
            return
        self._llm_seq += 1
        key = self._llm_seq
        prompt = {"system": system_prompt, "input": str(input_items)[:4000]}
        self._llms[key] = {
            "t": time.monotonic(),
            "model": _model_name(agent) or self.recorder.model,
            "prompt": prompt,
        }
        # Stash key on context when possible so on_llm_end can find it.
        try:
            context._verdictlog_llm_key = key
        except Exception:  # noqa: BLE001 - some contexts refuse new attributes; fall back to the last call
            self._last_llm_key = key

    async def on_llm_end(self, context, agent, response) -> None:
        if not self.record_model_calls:
            return
        key = getattr(context, "_verdictlog_llm_key", None) or self._last_llm_key
        run = self._llms.pop(key, None) if key is not None else None
        if not run:
            return
        self.recorder.model_call(
            self._subj(),
            run["model"],
            run["prompt"],
            str(response),
            run["t"],
            kind="llm_call",
        )

    async def on_agent_end(self, context, agent, output) -> None:
        self.recorder.send(
            {
                "type": "action.executed",
                "subject": self._subj(),
                "actor": self.recorder.ai_actor(_model_name(agent)),
                "outcome": "ok",
                "evidence": self.recorder._evidence(result=output),
                "attrs": self.recorder._attrs(
                    kind="agent_end", agent=getattr(agent, "name", None) or "agent"
                ),
            }
        )
