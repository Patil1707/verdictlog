"""Case evidence pack: timeline, findings and inclusion proofs for one subject."""

import json

import pytest
from _db import db_url
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from verdictlog import service
from verdictlog.api import create_app
from verdictlog.client import Verdictlog
from verdictlog.config import Settings
from verdictlog.db import make_engine
from verdictlog.export import build_case_pack, fetch_case_pack, format_case_text, write_case_pack
from verdictlog.models import Base


@pytest.fixture
def env(tmp_path):
    settings = Settings(
        database_url=db_url(tmp_path),
        keys_dir=str(tmp_path / "keys"),
        checkpoint_interval_seconds=0,
        rate_limit_per_minute=10_000,
    )
    app = create_app(settings)
    engine = make_engine(settings.database_url)
    Base.metadata.create_all(engine)
    S = sessionmaker(engine, expire_on_commit=False)
    with S() as s:
        org = service.create_org(s, "acme", "Acme Health")
        key = service.create_api_key(
            s, org, ["events:write", "records:read", "checkpoints:write", "streams:admin"]
        )
        s.commit()
    c = TestClient(app)
    H = {"Authorization": f"Bearer {key}"}
    r = c.post("/v1/streams", json={"name": "prior-auth", "profile": "us.prior_auth.v1"}, headers=H)
    assert r.status_code == 201, r.text
    return {"c": c, "H": H, "key": key, "app": app, "settings": settings}


def _post(env, event, idem=None):
    headers = {**env["H"]}
    if idem:
        headers["Idempotency-Key"] = idem
    r = env["c"].post("/v1/streams/prior-auth/events", json=event, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()


def test_build_and_write_case_pack(env, tmp_path):
    _post(
        env,
        {
            "type": "decision.proposed",
            "subject": "case-9",
            "actor": {"type": "ai", "id": "pa", "model": "m", "model_version": "1"},
            "outcome": "deny",
            "policy": {"id": "LS", "version": "1"},
            "confidence": "0.9",
            "evidence": {"inputs": "a" * 64},
        },
        "p1",
    )
    _post(
        env,
        {
            "type": "decision.finalized",
            "subject": "case-9",
            "actor": {"type": "ai", "id": "pa", "model": "m", "model_version": "1"},
            "outcome": "deny",
        },
        "f1",
    )
    env["c"].post("/v1/streams/prior-auth/checkpoints", headers=env["H"])

    client = Verdictlog(api_key=env["key"], base_url="http://testserver", retries=0)
    client._http = TestClient(env["app"], headers=env["H"])

    pack = fetch_case_pack(client, "prior-auth", "case-9")
    assert pack["kind"] == "case_evidence"
    assert pack["subject"] == "case-9"
    assert len(pack["timeline"]) >= 2
    assert pack["final"]["outcome"] == "deny"
    assert any(f["rule"] == "adverse_without_clinician" for f in pack["findings"])
    assert pack["checkpoint"] is not None
    assert pack["inclusion_proofs"]

    text = format_case_text(pack)
    assert "case-9" in text
    assert "Findings" in text

    out = write_case_pack(pack, tmp_path / "case-9.json")
    loaded = json.loads(out.read_text())
    assert loaded["subject"] == "case-9"

    folder = write_case_pack(pack, tmp_path / "case-9-dir", format="dir")
    assert (folder / "case.json").exists()
    assert (folder / "timeline.json").exists()
    assert (folder / "findings.json").exists()


def test_build_case_pack_missing_subject():
    with pytest.raises(KeyError):
        build_case_pack([], subject="x", stream="s")
