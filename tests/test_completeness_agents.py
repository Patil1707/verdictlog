"""Completeness report, Agents SDK hooks (duck-typed), FastAPI middleware."""

import pytest
from _db import db_url
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from verdictlog import service
from verdictlog.api import create_app
from verdictlog.client import Fingerprinter, Verdictlog
from verdictlog.completeness import compare_subjects, format_completeness, subjects_from_records
from verdictlog.config import Settings
from verdictlog.db import make_engine
from verdictlog.integrations.fastapi import VerdictlogMiddleware
from verdictlog.integrations.openai_agents import VerdictlogRunHooks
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

    def client():
        pl = Verdictlog(api_key=key, base_url="http://testserver", retries=0)
        pl._http = TestClient(app, headers={"Authorization": f"Bearer {key}"})
        return pl

    return {"client": client, "key": key, "app": app}


def test_completeness_lists_gaps(ledger):
    c = ledger["client"]()
    for sub in ("a", "b"):
        c.log(
            STREAM,
            {
                "type": "action.executed",
                "subject": sub,
                "actor": {"type": "system", "id": "t"},
                "outcome": "ok",
                "attrs": {"tool": "x"},
            },
        )
    records = c.records(STREAM)
    have = subjects_from_records(records)
    report = compare_subjects(have, ["a", "b", "c"], stream=STREAM)
    assert report["missing"] == ["c"]
    assert report["present"] == ["a", "b"]
    assert report["coverage"] == pytest.approx(2 / 3, rel=1e-3)
    text = format_completeness(report)
    assert "missing" in text and "c" in text

    count_only = compare_subjects(have, expected_count=5, stream=STREAM)
    assert count_only["missing_count"] == 3


@pytest.mark.anyio
async def test_openai_agents_hooks_record_tools(ledger):
    hooks = VerdictlogRunHooks(
        ledger["client"](),
        STREAM,
        agent_id="agent",
        subject="case-agents",
        fingerprinter=Fingerprinter(SECRET),
        model="gpt-test",
        model_version="1",
    )

    class Ctx:
        tool_call_id = "call-9"
        tool_name = "refund"
        tool_arguments = '{"order_id":"A1"}'

    class Tool:
        name = "refund"

    class Agent:
        name = "triage"
        model = "gpt-test"

    await hooks.on_tool_start(Ctx(), Agent(), Tool())
    await hooks.on_tool_end(Ctx(), Agent(), Tool(), "ok")
    await hooks.on_agent_end(Ctx(), Agent(), {"done": True})
    events = [r["entry"]["event"] for r in ledger["client"]().records(STREAM)]
    assert events[0]["type"] == "action.requested"
    assert events[1]["type"] == "action.executed" and events[1]["outcome"] == "ok"
    assert events[-1]["attrs"]["kind"] == "agent_end"


def test_fastapi_middleware_records_matched_paths(ledger):
    api = FastAPI()

    @api.post("/v1/tools/refund")
    def refund():
        return {"ok": True}

    @api.get("/health")
    def health():
        return {"ok": True}

    api.add_middleware(
        VerdictlogMiddleware,
        client=ledger["client"](),
        stream=STREAM,
        paths=["/v1/tools/"],
        agent_id="api",
        fingerprinter=Fingerprinter(SECRET),
        model="api",
        model_version="1",
    )
    tc = TestClient(api)
    assert tc.post("/v1/tools/refund", headers={"X-Verdictlog-Subject": "case-http"}).status_code == 200
    assert tc.get("/health").status_code == 200
    events = [r["entry"]["event"] for r in ledger["client"]().records(STREAM)]
    assert len(events) == 2  # requested + executed for refund only
    assert events[0]["subject"] == "case-http"
    assert events[0]["attrs"]["path"] == "/v1/tools/refund"
