"""Record CrewAI agent steps and tool use in Verdictlog.

    from verdictlog.client import Verdictlog, Fingerprinter
    from verdictlog.integrations.crewai import VerdictlogCrewRecorder

    rec = VerdictlogCrewRecorder(
        Verdictlog(api_key=..., base_url=...),
        stream="claims-crew", agent_id="claims-crew",
        fingerprinter=Fingerprinter(secret), subject="case-8812",
    )

    crew = Crew(
        agents=[...], tasks=[...],
        step_callback=rec.step_callback,
        task_callback=rec.task_callback,
    )
    crew.kickoff(inputs={...})

    # Or wrap individual tools:
    tool = rec.wrap_tool(my_tool)

CrewAI's callback shapes vary by version; this adapter accepts the common
step/task objects and dict-like payloads. Install CrewAI in your app
(`pip install crewai`); Verdictlog does not pin it.
"""

from __future__ import annotations

import time
import uuid
from typing import Any

from ..client import Fingerprinter, Verdictlog
from ._recorder import Recorder, RecordingError, safe_ref, safe_short

__all__ = ["RecordingError", "VerdictlogCrewRecorder"]


def _attr(obj: Any, *names: str, default=None):
    for n in names:
        if isinstance(obj, dict) and n in obj:
            return obj[n]
        if hasattr(obj, n):
            v = getattr(obj, n)
            if v is not None:
                return v
    return default


def _text(value: Any) -> str:
    if value is None:
        return ""
    if hasattr(value, "raw"):
        return str(value.raw)
    if hasattr(value, "result"):
        return _text(value.result)
    return str(value)


class VerdictlogCrewRecorder:
    def __init__(
        self,
        client: Verdictlog,
        stream: str,
        *,
        agent_id: str = "crewai-agent",
        subject: str | None = None,
        fingerprinter: Fingerprinter | None = None,
        fail_closed: bool = False,
        model: str | None = None,
        model_version: str | None = None,
        model_digest: str | None = None,
    ):
        self.subject = subject or f"crew:{uuid.uuid4().hex[:12]}"
        self.recorder = Recorder(
            client=client,
            stream=stream,
            agent_id=agent_id,
            model=model,
            model_version=model_version,
            model_digest=model_digest,
            fingerprinter=fingerprinter,
            fail_closed=fail_closed,
            extra_attrs={"framework": "crewai"},
        )

    def step_callback(self, step_output: Any) -> None:
        """Pass to Crew(..., step_callback=rec.step_callback)."""
        subject = safe_ref(self.subject, "crew")
        tool = _attr(step_output, "tool", "tool_name", default=None)
        text = _text(step_output)
        # Tool steps
        if tool:
            started = self.recorder.requested(subject, str(tool), text, model=self.recorder.model)
            err = _attr(step_output, "error", default=None)
            self.recorder.executed(subject, str(tool), started, result=None if err else text, error=err)
            return
        # Thought / finish style steps → model call
        model = _attr(step_output, "model", default=self.recorder.model)
        self.recorder.model_call(subject, model, text, text, time.monotonic(), kind="crew_step")

    def task_callback(self, task_output: Any) -> None:
        """Pass to Crew(..., task_callback=rec.task_callback)."""
        subject = safe_ref(self.subject, "crew")
        name = safe_short(_attr(task_output, "name", "description", default="task"), "task")
        result = _text(task_output)
        started = time.monotonic()
        self.recorder.send(
            {
                "type": "action.executed",
                "subject": subject,
                "actor": self.recorder.ai_actor(),
                "outcome": "ok",
                "duration_ms": 0,
                "evidence": self.recorder._evidence(result=result),
                "attrs": self.recorder._attrs(kind="crew_task", task=name),
            }
        )
        _ = started

    def wrap_tool(self, tool: Any) -> Any:
        """Wrap a CrewAI tool (object with `.name` and `.run` / `_run` / callable)."""
        name = str(_attr(tool, "name", default=getattr(tool, "__name__", "tool")))
        run_attr = None
        for cand in ("run", "_run", "func", "__call__"):
            if callable(getattr(tool, cand, None)):
                run_attr = cand
                break
        if run_attr is None:
            raise TypeError(f"cannot wrap tool {name!r}: no callable run method")

        original = getattr(tool, run_attr)
        recorder = self.recorder
        subject = self.subject

        def wrapped(*args, **kwargs):
            payload = kwargs or (args[0] if args else None)
            started = recorder.requested(subject, name, payload, model=recorder.model)
            try:
                result = original(*args, **kwargs)
            except Exception as e:
                recorder.executed(subject, name, started, error=e)
                raise
            recorder.executed(subject, name, started, result=result)
            return result

        try:
            setattr(tool, run_attr, wrapped)
            return tool
        except Exception:  # noqa: BLE001 - any refusal to set the attribute means we wrap instead
            # Immutable tool objects: return a tiny proxy
            class _Proxy:
                def __init__(self, inner):
                    self._inner = inner
                    self.name = name

                def run(self, *a, **k):
                    return wrapped(*a, **k)

                def __getattr__(self, item):
                    return getattr(self._inner, item)

            return _Proxy(tool)
