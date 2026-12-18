"""MCP plug-ins for Verdictlog.

1. Recording proxy: put it in front of any MCP server. The agent sees the same
   tools, and every call is logged (`action.requested` before it is forwarded,
   `action.executed` after). With --fail-closed, a call that can't be recorded
   is refused instead of run, so nothing happens off the record.

       verdictlog mcp-proxy --stream agent-actions --agent-id my-agent -- npx -y @modelcontextprotocol/server-filesystem /data

2. Verdictlog server: gives an agent tools to log its own decisions and to
   check the record (record_decision, compliance_report, verify_log).

       verdictlog mcp-server --stream prior-auth

Both read VL_API_KEY and VL_BASE_URL (default http://127.0.0.1:8030), and
VL_FINGERPRINT_SECRET to fingerprint tool arguments and results.

Requires: pip install "verdictlog[mcp]"
"""

from __future__ import annotations

import os
import uuid
from contextlib import AsyncExitStack, suppress
from typing import Any

try:
    import anyio
    from mcp import Client, StdioServerParameters, types
    from mcp.server.lowlevel import Server
    from mcp.server.mcpserver import MCPServer
    from mcp.server.stdio import stdio_server
except ImportError as e:  # pragma: no cover
    raise ImportError('install the MCP extra: pip install "verdictlog[mcp]"') from e

from .. import __version__
from ..client import Fingerprinter, Verdictlog
from ._recorder import Recorder, RecordingError

__all__ = ["RecordingProxy", "build_verdictlog_server", "client_from_env", "recorder_from_env"]


def client_from_env() -> Verdictlog:
    key = os.environ.get("VL_API_KEY")
    if not key:
        raise SystemExit("set VL_API_KEY to a Verdictlog API key")
    return Verdictlog(api_key=key, base_url=os.environ.get("VL_BASE_URL", "http://127.0.0.1:8030"))


def recorder_from_env(
    stream: str,
    agent_id: str,
    model: str | None,
    model_version: str | None,
    fail_closed: bool,
    client: Verdictlog | None = None,
    model_digest: str | None = None,
) -> Recorder:
    secret = os.environ.get("VL_FINGERPRINT_SECRET")
    return Recorder(
        client=client or client_from_env(),
        stream=stream,
        agent_id=agent_id,
        model=model,
        model_version=model_version,
        fingerprinter=Fingerprinter(secret) if secret else None,
        fail_closed=fail_closed,
        model_digest=model_digest,
    )


def _result_text(result: Any) -> str:
    if isinstance(result, types.CallToolResult):
        parts = [getattr(c, "text", None) or c.model_dump_json() for c in result.content]
        if result.structured_content is not None:
            parts.append(repr(result.structured_content))
        return "\n".join(parts)
    return repr(result)


class RecordingProxy:
    """An MCP server that forwards to an upstream MCP server and records every tool call.

    upstream: anything mcp.Client accepts: StdioServerParameters, a URL, or
    (in tests) a Server/MCPServer instance.
    """

    def __init__(
        self, upstream: Any, recorder: Recorder, *, subject: str | None = None, name: str = "upstream"
    ):
        self.upstream = upstream
        self.recorder = recorder
        self.subject = subject or f"mcp:{uuid.uuid4().hex[:16]}"
        self.upstream_name = name
        self._client: Client | None = None
        self._stack = AsyncExitStack()
        self.server = Server(
            "verdictlog-proxy",
            version=__version__,
            instructions="Tool calls through this server are recorded in Verdictlog.",
            on_list_tools=self._list_tools,
            on_call_tool=self._call_tool,
        )

    async def __aenter__(self) -> RecordingProxy:
        self._client = await self._stack.enter_async_context(Client(self.upstream))
        return self

    async def __aexit__(self, *exc) -> None:
        await self._stack.aclose()

    def _upstream(self) -> Client:
        if self._client is None:
            raise RuntimeError("RecordingProxy must be used inside 'async with'")
        return self._client

    async def _list_tools(self, ctx, params) -> types.ListToolsResult:
        return await self._upstream().list_tools(cursor=params.cursor if params else None)

    async def _call_tool(self, ctx, params: types.CallToolRequestParams) -> types.CallToolResult:
        upstream = self._upstream()
        rec, tool, args = self.recorder, params.name, params.arguments or {}
        try:
            started = await anyio.to_thread.run_sync(
                lambda: rec.requested(self.subject, tool, args, server=self.upstream_name)
            )
        except RecordingError as e:
            return types.CallToolResult(
                is_error=True,
                content=[
                    types.TextContent(
                        type="text",
                        text=f"Refused: this call could not be recorded, so it was not run. ({e})",
                    )
                ],
            )
        try:
            result = await upstream.call_tool(tool, args)
        except Exception as e:
            err = e  # `e` is unbound once the except block ends; keep our own reference
            await anyio.to_thread.run_sync(lambda: self._safe_executed(tool, started, error=err))
            raise
        failed = bool(getattr(result, "is_error", False))
        await anyio.to_thread.run_sync(
            lambda: self._safe_executed(
                tool,
                started,
                result=None if failed else _result_text(result),
                error="tool reported an error" if failed else None,
            )
        )
        return result

    def _safe_executed(self, tool, started, **kw) -> None:
        # The call already ran: a failure to record its result must not hide the result.
        with suppress(RecordingError):
            self.recorder.executed(
                self.subject, tool, started, actor_id=self.upstream_name, server=self.upstream_name, **kw
            )

    async def serve_stdio(self) -> None:
        async with stdio_server() as (read, write):
            await self.server.run(read, write, self.server.create_initialization_options())


def build_verdictlog_server(
    client: Verdictlog,
    stream: str,
    *,
    agent_id: str = "mcp-agent",
    model: str | None = None,
    model_version: str | None = None,
    model_digest: str | None = None,
) -> MCPServer:
    """An MCP server with tools for logging decisions and checking the record."""
    rec = Recorder(
        client=client,
        stream=stream,
        agent_id=agent_id,
        model=model,
        model_version=model_version,
        fail_closed=True,
        model_digest=model_digest,
    )
    srv = MCPServer(
        "verdictlog",
        version=__version__,
        instructions=(
            "Use record_decision to put each decision you make on the tamper-evident record, before acting on it. "
            "Never include names, dates of birth or other personal data: use a case reference as the subject."
        ),
    )

    # Hints for clients, all four written out on every tool (some directories and
    # scanners require that).
    # The tools talk only to the configured Verdictlog server (closed world).
    # record_decision appends a new entry on every call and never changes or
    # removes earlier ones; the other two only read.
    appends = types.ToolAnnotations(
        title="Record a decision",
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=False,
        open_world_hint=False,
    )

    @srv.tool(structured_output=True, annotations=appends)
    def record_decision(
        subject: str,
        outcome: str,
        stage: str = "proposed",
        reasons: list[str] | None = None,
        confidence: str | None = None,
        policy_id: str | None = None,
        policy_version: str | None = None,
    ) -> dict[str, Any]:
        """Record a decision. subject: a case reference (no personal data). outcome: a short lowercase word
        such as approve, deny, escalate. stage: proposed (your recommendation) or finalized (the decision taken).
        confidence: a decimal between 0 and 1 as text, e.g. "0.82"."""
        if stage not in ("proposed", "finalized"):
            raise ValueError("stage must be proposed or finalized")
        event: dict = {
            "type": f"decision.{stage}",
            "subject": subject,
            "outcome": outcome,
            "actor": rec.ai_actor(),
            "reasons": list(reasons or []),
        }
        if confidence is not None:
            event["confidence"] = confidence
        if policy_id:
            event["policy"] = {"id": policy_id, "version": policy_version or "1"}
        r = rec.send(event)
        r = r or {}
        return {"recorded": True, "seq": r.get("entry", {}).get("seq"), "entry_hash": r.get("entry_hash")}

    @srv.tool(
        structured_output=True,
        annotations=types.ToolAnnotations(
            title="Compliance report",
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=False,
        ),
    )
    def compliance_report() -> dict[str, Any]:
        """The compliance summary for this stream: counts, findings and model versions."""
        return client.report(stream)

    @srv.tool(
        structured_output=True,
        annotations=types.ToolAnnotations(
            title="Verify the log",
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=False,
        ),
    )
    def verify_log() -> dict[str, Any]:
        """Re-check every record of this stream: hash chain, signatures and the latest checkpoint."""
        from .. import verifier as V
        from ..client import VerdictlogError

        records, keys = client.records(stream), client.public_keys()
        _ok, checked, problem = V.check_records(records, keys)
        problems = [problem] if problem else []
        try:
            cp = client._request("GET", f"/v1/streams/{stream}/checkpoints/latest")
        except VerdictlogError as e:
            if e.status != 404:
                raise
            cp = None
        if cp:
            if not V.check_checkpoint(cp, keys):
                problems.append("latest checkpoint: signature invalid or unknown key")
            elif not V.check_checkpoint_matches(cp, records):
                problems.append("latest checkpoint does not match the records")
        return {
            "ok": not problems,
            "records_checked": checked,
            "records": len(records),
            "problems": problems,
            "checkpoint_tree_size": cp["body"]["tree_size"] if cp else None,
        }

    return srv


def run_proxy(
    command: list[str],
    stream: str,
    agent_id: str,
    model: str | None,
    model_version: str | None,
    fail_closed: bool,
    subject: str | None,
    server_name: str | None = None,
    model_digest: str | None = None,
) -> int:
    if not command:
        raise SystemExit(
            "give the upstream server command after --, e.g. -- npx -y @modelcontextprotocol/server-memory"
        )
    rec = recorder_from_env(stream, agent_id, model, model_version, fail_closed, model_digest=model_digest)
    upstream = StdioServerParameters(command=command[0], args=command[1:])

    async def main():
        async with RecordingProxy(
            upstream, rec, subject=subject, name=server_name or os.path.basename(command[0])
        ) as proxy:
            await proxy.serve_stdio()

    anyio.run(main)
    return 0


def run_server(
    stream: str, agent_id: str, model: str | None, model_version: str | None, model_digest: str | None = None
) -> int:
    build_verdictlog_server(
        client_from_env(),
        stream,
        agent_id=agent_id,
        model=model,
        model_version=model_version,
        model_digest=model_digest,
    ).run("stdio")
    return 0
