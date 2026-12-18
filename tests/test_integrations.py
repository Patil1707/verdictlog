"""LangChain and MCP plug-ins, end to end against a real (in-process) ledger."""

import json

import anyio
import pytest
from _db import db_url
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from verdictlog import service
from verdictlog import verifier as V
from verdictlog.api import create_app
from verdictlog.client import Fingerprinter, Verdictlog, VerdictlogError
from verdictlog.config import Settings
from verdictlog.db import make_engine
from verdictlog.models import Base

SECRET = "s" * 32
STREAM = "agent-actions"


@pytest.fixture
def ledger(tmp_path):
    settings = Settings(
        database_url=db_url(tmp_path),
        keys_dir=str(tmp_path / "keys"),
        checkpoint_interval_seconds=0,
        rate_limit_per_minute=100_000,
    )
    app = create_app(settings)
    engine = make_engine(settings.database_url)
    Base.metadata.create_all(engine)
    with sessionmaker(engine, expire_on_commit=False)() as s:
        org = service.create_org(s, "acme", "Acme")
        key = service.create_api_key(
            s, org, ["events:write", "records:read", "checkpoints:write", "streams:admin", "reviewers:admin"]
        )
        s.commit()
    tc = TestClient(app, headers={"Authorization": f"Bearer {key}"})
    assert tc.post("/v1/streams", json={"name": STREAM, "profile": "generic.v1"}).status_code == 201

    def client(api_key=key):
        pl = Verdictlog(api_key=api_key, base_url="http://testserver", retries=0)
        pl._http = TestClient(app, headers={"Authorization": f"Bearer {api_key}"})
        return pl

    def events():
        return [r["entry"]["event"] for r in client().records(STREAM)]

    return {"client": client, "events": events, "tc": tc}


def assert_verifies(ledger):
    pl = ledger["client"]()
    ok, _n, problem = V.check_records(pl.records(STREAM), pl.public_keys())
    assert ok, problem


# ---------------------------------------------------------------- LangChain
lc = pytest.importorskip("langchain_core")
from langchain_core.language_models.fake_chat_models import FakeListChatModel  # noqa: E402
from langchain_core.tools import tool  # noqa: E402

from verdictlog.integrations.langchain import RecordingError, VerdictlogCallbackHandler  # noqa: E402


def make_tools():
    calls = []

    @tool
    def refund(order_id: str, amount: int) -> str:
        """Refund an order."""
        calls.append(order_id)
        return f"refunded {amount} on {order_id}"

    @tool
    def broken(x: str) -> str:
        """Always fails."""
        raise ValueError("upstream down")

    return refund, broken, calls


def test_langchain_records_tool_calls_with_fingerprints(ledger):
    refund, _, calls = make_tools()
    fp = Fingerprinter(SECRET)
    h = VerdictlogCallbackHandler(
        ledger["client"](),
        STREAM,
        agent_id="support-bot",
        fingerprinter=fp,
        model="gpt-x",
        model_version="2026-06",
    )
    assert refund.invoke({"order_id": "A1", "amount": 5}, config={"callbacks": [h]}) == "refunded 5 on A1"
    assert calls == ["A1"]
    req, done = ledger["events"]()
    assert req["type"] == "action.requested" and done["type"] == "action.executed"
    assert req["subject"] == done["subject"] and req["subject"].startswith("run:")
    assert req["actor"] == {"type": "ai", "id": "support-bot", "model": "gpt-x", "model_version": "2026-06"}
    assert req["attrs"]["tool"] == "refund" and done["outcome"] == "ok"
    assert done["evidence"]["result"] == fp.digest("refunded 5 on A1")  # provable later, never sent in clear
    assert "A1" not in str(ledger["events"]())  # no raw arguments in the ledger
    assert_verifies(ledger)


def test_langchain_records_tool_errors(ledger):
    _, broken, _ = make_tools()
    h = VerdictlogCallbackHandler(ledger["client"](), STREAM)
    with pytest.raises(ValueError):
        broken.invoke({"x": "y"}, config={"callbacks": [h]})
    done = ledger["events"]()[-1]
    assert done["outcome"] == "error" and done["attrs"]["error_type"] == "ValueError"
    assert "evidence" not in done or not done["evidence"]


def test_langchain_fail_closed_blocks_the_tool(ledger):
    refund, _, calls = make_tools()
    h = VerdictlogCallbackHandler(ledger["client"]("vl_000000000000_wrongkey"), STREAM, fail_closed=True)
    with pytest.raises(RecordingError):
        refund.invoke({"order_id": "A2", "amount": 1}, config={"callbacks": [h]})
    assert calls == []  # the refund never ran


def test_langchain_fail_open_keeps_working(ledger, caplog):
    refund, _, calls = make_tools()
    h = VerdictlogCallbackHandler(ledger["client"]("vl_000000000000_wrongkey"), STREAM)
    assert refund.invoke({"order_id": "A3", "amount": 1}, config={"callbacks": [h]})
    assert calls == ["A3"] and "could not record" in caplog.text


def test_langchain_records_model_calls(ledger):
    model = FakeListChatModel(responses=["approve"])
    fp = Fingerprinter(SECRET)
    h = VerdictlogCallbackHandler(ledger["client"](), STREAM, fingerprinter=fp, model="fake-model")
    assert model.invoke("Should we approve?", config={"callbacks": [h]}).content == "approve"
    ev = ledger["events"]()[-1]
    assert ev["type"] == "action.executed" and ev["attrs"]["kind"] == "llm_call"
    assert ev["actor"]["type"] == "ai" and ev["actor"]["model"] == "fake-model"
    assert set(ev["evidence"]) == {"prompt", "response"}


# ---------------------------------------------------------------- MCP
pytest.importorskip("mcp")
from mcp import Client  # noqa: E402
from mcp.server.mcpserver import MCPServer  # noqa: E402

from verdictlog.integrations._recorder import Recorder  # noqa: E402
from verdictlog.integrations.mcp import RecordingProxy, build_verdictlog_server  # noqa: E402


def make_upstream():
    calls = []
    up = MCPServer("files")

    @up.tool()
    def delete_file(path: str) -> str:
        """Delete a file."""
        calls.append(path)
        return f"deleted {path}"

    @up.tool()
    def explode() -> str:
        """Always fails."""
        raise RuntimeError("disk on fire")

    return up, calls


def run_through_proxy(recorder, *steps):
    up, calls = make_upstream()

    async def main():
        out = []
        async with (
            RecordingProxy(up, recorder, subject="session-1", name="files") as proxy,
            Client(proxy.server) as c,
        ):
            names = [t.name for t in (await c.list_tools()).tools]
            for name, args in steps:
                out.append(await c.call_tool(name, args))
        return names, out

    names, out = anyio.run(main)
    return names, out, calls


def test_mcp_proxy_forwards_and_records_every_call(ledger):
    fp = Fingerprinter(SECRET)
    rec = Recorder(
        ledger["client"](),
        STREAM,
        agent_id="claude-agent",
        model="claude",
        model_version="x",
        fingerprinter=fp,
    )
    names, out, calls = run_through_proxy(rec, ("delete_file", {"path": "/tmp/a"}), ("explode", {}))
    assert sorted(names) == ["delete_file", "explode"]  # the agent sees the upstream's tools
    assert calls == ["/tmp/a"] and not out[0].is_error and out[1].is_error
    evs = ledger["events"]()
    assert [(e["type"], e["attrs"]["tool"], e.get("outcome")) for e in evs] == [
        ("action.requested", "delete_file", None),
        ("action.executed", "delete_file", "ok"),
        ("action.requested", "explode", None),
        ("action.executed", "explode", "error"),
    ]
    assert {e["subject"] for e in evs} == {"session-1"}
    assert evs[0]["evidence"]["arguments"] == fp.digest({"path": "/tmp/a"})
    assert "/tmp/a" not in str(evs)
    assert_verifies(ledger)


def test_mcp_proxy_fail_closed_refuses_unrecorded_calls(ledger):
    rec = Recorder(ledger["client"]("vl_000000000000_wrongkey"), STREAM, fail_closed=True)
    _, out, calls = run_through_proxy(rec, ("delete_file", {"path": "/etc/important"}))
    assert calls == []  # the delete never reached the server
    assert out[0].is_error and "Refused" in out[0].content[0].text


def test_mcp_server_tools_log_and_verify(ledger):
    srv = build_verdictlog_server(
        ledger["client"](), STREAM, agent_id="pa-agent", model="pa-model", model_version="2.4"
    )

    async def main():
        async with Client(srv) as c:
            tools = {t.name: t.annotations for t in (await c.list_tools()).tools}
            r1 = await c.call_tool(
                "record_decision",
                {"subject": "case-9", "outcome": "deny", "reasons": ["therapy<6w"], "confidence": "0.81"},
            )
            ledger["tc"].post(f"/v1/streams/{STREAM}/checkpoints")
            r2 = await c.call_tool("verify_log", {})
            r3 = await c.call_tool(
                "record_decision", {"subject": "case-9", "outcome": "deny", "stage": "maybe"}
            )
            return tools, r1, r2, r3

    tools, r1, r2, r3 = anyio.run(main)
    assert set(tools) == {"record_decision", "compliance_report", "verify_log"}
    rd = tools["record_decision"]  # appends only: never read-only, never destructive
    assert (rd.read_only_hint, rd.destructive_hint, rd.idempotent_hint, rd.open_world_hint) == (
        False,
        False,
        False,
        False,
    )
    for name in ("compliance_report", "verify_log"):
        t = tools[name]
        assert (t.read_only_hint, t.destructive_hint, t.idempotent_hint, t.open_world_hint) == (
            True,
            False,
            True,
            False,
        )
    assert not r1.is_error and r1.structured_content["seq"] == 1
    assert r2.structured_content["ok"] is True and r2.structured_content["checkpoint_tree_size"] == 1
    assert r3.is_error
    ev = ledger["events"]()[0]
    assert ev["type"] == "decision.proposed" and ev["actor"]["model_version"] == "2.4"


def test_client_creates_streams_once(ledger):
    vl = ledger["client"]()
    first = vl.create_stream("my-agent", profile="us.prior_auth.v2")
    again = vl.create_stream("my-agent", profile="us.prior_auth.v2")
    assert first["name"] == again["name"] == "my-agent"
    assert [s["name"] for s in vl.streams()].count("my-agent") == 1
    with pytest.raises(VerdictlogError):
        vl.create_stream("my-agent", exist_ok=False)


# ---------------------------------------------------------------- MedGemma 2 example
def _load_example(name):
    import importlib.util
    from pathlib import Path

    path = Path(__file__).resolve().parent.parent / "examples" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"example_{name}", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_medgemma_example_records_and_flags_the_unreviewed_denial(ledger):
    ex = _load_example("medgemma_prior_auth")
    vl = ledger["client"]()
    fp = Fingerprinter("test-fingerprint-secret-0123456789abcdef")
    lines = []
    weights = "sha256:" + "5e" * 32
    result = ex.run_demo(
        vl,
        ex.ScriptedMedGemma(),
        model="medgemma2-scripted",
        model_version="demo",
        stream="medgemma-pa",
        fp=fp,
        model_digest=weights,
        out=lines.append,
    )
    cases = result["cases"]
    assert result["verified"] is True
    assert (cases["A"]["proposed"], cases["A"]["final"], cases["A"]["findings"]) == ("approve", "approve", [])
    assert (cases["B"]["proposed"], cases["B"]["final"], cases["B"]["findings"]) == ("deny", "pend", [])
    assert cases["C"]["final"] == "deny" and cases["C"]["findings"] == [
        "Denial not decided by a licensed clinician"
    ]
    assert result["report"]["human_overrides_of_ai"] == 1
    assert result["report"]["model_digests"] == {"medgemma2-scripted demo": {weights: 3}}

    events = [r["entry"]["event"] for r in vl.records("medgemma-pa")]
    a = [e for e in events if e.get("subject") == cases["A"]["subject"]]
    tools = [e["attrs"]["tool"] for e in a if e["type"] == "action.requested"]
    assert sorted(tools) == [
        "get_policy",
        "get_request",
        "search_fhir",
        "search_fhir",
        "search_fhir",
        "submit_recommendation",
    ]
    assert any(e["type"] == "action.executed" and e["attrs"].get("kind") == "llm_call" for e in a)
    ai_events = [e for e in a if e["actor"]["type"] == "ai"]  # model calls, tool requests, proposal
    assert ai_events and all(e["actor"]["model_digest"] == weights for e in ai_events)
    # the records themselves never reach the ledger, only keyed fingerprints of them
    text = json.dumps(events)
    assert "72148" not in text and "synthetic-a" not in text and "Radiculopathy" not in text


def _fake_openai(tool_args='{"order_id": "A7", "amount": 20}'):
    from types import SimpleNamespace as NS

    call = NS(id="call_1", function=NS(name="refund", arguments=tool_args))
    resp = NS(choices=[NS(message=NS(content="", tool_calls=[call]))])
    sent = []

    def create(*args, **kwargs):
        sent.append(kwargs)
        return resp

    return NS(chat=NS(completions=NS(create=create))), sent


def test_openai_wrapper_records_each_requested_tool_call(ledger):
    from verdictlog.integrations.openai import VerdictlogOpenAI

    client, sent = _fake_openai()
    oai = VerdictlogOpenAI(client, ledger["client"](), STREAM, subject="session-7", model="gpt-test")
    oai.chat.completions.create(model="gpt-test", messages=[{"role": "user", "content": "refund A7"}])
    assert len(sent) == 1
    requested = [e for e in ledger["events"]() if e["type"] == "action.requested"]
    assert len(requested) == 1
    assert requested[0]["subject"] == "session-7"
    assert requested[0]["attrs"]["tool"] == "refund"


def test_openai_wrapper_fail_closed_surfaces_a_recording_failure(ledger):
    """With fail_closed, a tool call that cannot be recorded must not pass silently."""
    from verdictlog.integrations.openai import VerdictlogOpenAI

    client, _ = _fake_openai()
    oai = VerdictlogOpenAI(
        client,
        ledger["client"]("vl_000000000000_wrongkey"),
        STREAM,
        record_model_calls=False,
        fail_closed=True,
    )
    with pytest.raises(RecordingError):
        oai.chat.completions.create(model="gpt-test", messages=[{"role": "user", "content": "refund A7"}])


def test_openai_wrapper_tolerates_an_unexpected_response_shape(ledger):
    from types import SimpleNamespace as NS

    from verdictlog.integrations.openai import VerdictlogOpenAI

    client = NS(chat=NS(completions=NS(create=lambda **_: NS(choices=[]))))
    oai = VerdictlogOpenAI(client, ledger["client"](), STREAM, record_model_calls=False)
    oai.chat.completions.create(model="gpt-test", messages=[])
    assert [e for e in ledger["events"]() if e["type"] == "action.requested"] == []


def test_mcp_proxy_records_an_upstream_that_fails_to_answer(ledger):
    """If the upstream server itself breaks (not a tool error), the failure is still recorded."""
    from mcp.shared.exceptions import MCPError

    rec = Recorder(ledger["client"](), STREAM, agent_id="claude-agent")
    up, calls = make_upstream()

    async def broken_call_tool(*args, **kwargs):
        raise ConnectionError("upstream went away")

    async def main():
        async with (
            RecordingProxy(up, rec, subject="session-9", name="files") as proxy,
            Client(proxy.server) as c,
        ):
            proxy._client.call_tool = broken_call_tool
            with pytest.raises(MCPError):  # the agent sees an internal error, not a result
                await c.call_tool("delete_file", {"path": "/tmp/b"})

    anyio.run(main)
    assert calls == []
    evs = ledger["events"]()
    assert [(e["type"], e.get("outcome")) for e in evs] == [
        ("action.requested", None),
        ("action.executed", "error"),
    ]
    assert evs[1]["attrs"]["error_type"] == "ConnectionError"
