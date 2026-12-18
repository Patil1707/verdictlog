"""OpenAI / CrewAI adapters (mocked) and FHIR case export."""

import json
from types import SimpleNamespace

import pytest
from _db import db_url
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from verdictlog import service
from verdictlog.api import create_app
from verdictlog.client import Fingerprinter, Verdictlog
from verdictlog.config import Settings
from verdictlog.db import make_engine
from verdictlog.export import fetch_case_pack, write_case_pack
from verdictlog.fhir import case_to_fhir_bundle
from verdictlog.integrations.crewai import VerdictlogCrewRecorder
from verdictlog.integrations.openai import VerdictlogOpenAI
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
            s, org, ["events:write", "records:read", "checkpoints:write", "streams:admin"]
        )
        s.commit()
    tc = TestClient(app, headers={"Authorization": f"Bearer {key}"})
    assert tc.post("/v1/streams", json={"name": STREAM, "profile": "generic.v1"}).status_code == 201
    assert (
        tc.post("/v1/streams", json={"name": "prior-auth", "profile": "us.prior_auth.v1"}).status_code == 201
    )

    def client():
        pl = Verdictlog(api_key=key, base_url="http://testserver", retries=0)
        pl._http = TestClient(app, headers={"Authorization": f"Bearer {key}"})
        return pl

    def events(stream=STREAM):
        return [r["entry"]["event"] for r in client().records(stream)]

    return {"client": client, "events": events, "app": app, "key": key, "tc": tc}


class _FakeCompletions:
    def __init__(self, resp):
        self._resp = resp

    def create(self, **kwargs):
        self.last_kwargs = kwargs
        return self._resp


class _FakeChat:
    def __init__(self, resp):
        self.completions = _FakeCompletions(resp)


class _FakeOpenAI:
    def __init__(self, resp):
        self.chat = _FakeChat(resp)


def _tool_response():
    fn = SimpleNamespace(name="refund", arguments='{"order_id":"A1","amount":5}')
    tool_call = SimpleNamespace(id="call_1", function=fn)
    message = SimpleNamespace(content=None, tool_calls=[tool_call])
    choice = SimpleNamespace(message=message)
    return SimpleNamespace(choices=[choice])


def test_openai_records_completion_and_tools(ledger):
    resp = _tool_response()
    raw = _FakeOpenAI(resp)
    vl = VerdictlogOpenAI(
        raw,
        ledger["client"](),
        STREAM,
        agent_id="bot",
        fingerprinter=Fingerprinter(SECRET),
        model="gpt-test",
    )
    out = vl.chat.completions.create(
        model="gpt-test",
        messages=[{"role": "user", "content": "refund A1"}],
        subject="case-oa",
    )
    assert out is resp
    ev = ledger["events"]()
    assert any(e["type"] == "action.executed" and e["attrs"].get("kind") == "llm_call" for e in ev)
    assert any(e["type"] == "action.requested" and e["attrs"].get("tool") == "refund" for e in ev)

    msgs = vl.run_tools(resp, {"refund": lambda order_id, amount: f"refunded {amount}"}, subject="case-oa")
    assert msgs[0]["role"] == "tool" and "refunded 5" in msgs[0]["content"]
    assert ledger["events"]()[-1]["type"] == "action.executed"
    assert ledger["events"]()[-1]["outcome"] == "ok"


def test_crewai_step_and_wrap_tool(ledger):
    rec = VerdictlogCrewRecorder(
        ledger["client"](),
        STREAM,
        agent_id="crew",
        subject="case-crew",
        fingerprinter=Fingerprinter(SECRET),
        model="crew-model",
    )
    rec.step_callback({"tool": "lookup", "raw": "member 9"})
    ev = ledger["events"]()
    assert ev[0]["type"] == "action.requested" and ev[1]["type"] == "action.executed"
    assert ev[0]["subject"] == "case-crew"

    class Tool:
        name = "ping"

        def run(self, x):
            return f"pong:{x}"

    tool = rec.wrap_tool(Tool())
    assert tool.run("z") == "pong:z"
    assert ledger["events"]()[-1]["outcome"] == "ok"


def test_fhir_bundle_from_case(ledger, tmp_path):
    c = ledger["client"]()
    c.log(
        "prior-auth",
        {
            "type": "decision.proposed",
            "subject": "case-fhir",
            "actor": {"type": "ai", "id": "pa", "model": "m", "model_version": "1"},
            "outcome": "deny",
            "policy": {"id": "LS", "version": "1"},
            "confidence": "0.9",
            "evidence": {"inputs": "a" * 64},
        },
    )
    c.log(
        "prior-auth",
        {
            "type": "decision.finalized",
            "subject": "case-fhir",
            "actor": {"type": "ai", "id": "pa", "model": "m", "model_version": "1"},
            "outcome": "deny",
        },
    )
    c.checkpoint("prior-auth")
    pack = fetch_case_pack(c, "prior-auth", "case-fhir")
    bundle = case_to_fhir_bundle(pack)
    assert bundle["resourceType"] == "Bundle"
    types = [e["resource"]["resourceType"] for e in bundle["entry"]]
    assert types.count("AuditEvent") >= 2
    assert "Provenance" in types
    text = json.dumps(bundle)  # every own system/extension under the project namespace
    assert "verdictlog.dev" not in text and text.count("https://github.com/Patil1707/verdictlog/fhir/") >= 5
    path = write_case_pack(pack, tmp_path / "case.fhir.json", format="fhir")
    loaded = json.loads(path.read_text())
    assert loaded["resourceType"] == "Bundle"
