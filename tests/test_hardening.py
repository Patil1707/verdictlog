"""Rule-pack plug-ins and security hardening."""

import pytest
from _db import db_url
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from verdictlog import profiles, service
from verdictlog.api import create_app
from verdictlog.config import Settings
from verdictlog.db import make_engine
from verdictlog.models import Base
from verdictlog.profiles import PROFILES, Profile, Rule


def make(tmp_path, **kw):
    settings = Settings(
        database_url=kw.pop("database_url", None) or db_url(tmp_path),
        keys_dir=str(tmp_path / "keys"),
        checkpoint_interval_seconds=0,
        **kw,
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
    return TestClient(app, headers={"Authorization": f"Bearer {key}"}), settings, key


# ---------------------------------------------------------------- rule packs
class FakeEntryPoint:
    def __init__(self, name, obj):
        self.name, self._obj = name, obj

    def load(self):
        if isinstance(self._obj, Exception):
            raise self._obj
        return self._obj


def late_denial(s):
    return s["final"] is not None and s["final"]["outcome"] == "deny" and not s["reviews"]


PACK = Profile(
    name="us.test_state.2026.v1",
    description="test pack",
    version="2026.1",
    tier="commercial",
    outcomes={"approve", "deny"},
    rules=[
        Rule("unreviewed_denial", "Denial with no review", "high", late_denial, reference="Test Code 1.2(b)")
    ],
)


@pytest.fixture
def clean_registry():
    before = dict(PROFILES)
    yield
    PROFILES.clear()
    PROFILES.update(before)


def test_rule_packs_load_from_entry_points_and_run(tmp_path, clean_registry):
    loaded = profiles.load_plugins(
        [
            FakeEntryPoint("good", PACK),
            FakeEntryPoint("factory", lambda: [Profile(name="x.factory.v1", description="from a function")]),
            FakeEntryPoint("broken", ImportError("missing dependency")),  # skipped, never fatal
            FakeEntryPoint(
                "clash", Profile(name="us.prior_auth.v1", description="tries to replace the baseline")
            ),
        ]
    )
    assert loaded == ["us.test_state.2026.v1", "x.factory.v1"]
    assert PROFILES["us.prior_auth.v1"].tier == "community"  # the built-in was not replaced
    assert PROFILES["us.test_state.2026.v1"].source == "good"

    c, _, _ = make(tmp_path)
    listed = {p["name"]: p for p in c.get("/v1/profiles").json()["profiles"]}
    assert listed["us.test_state.2026.v1"]["rules"][0]["reference"] == "Test Code 1.2(b)"
    assert listed["us.test_state.2026.v1"]["tier"] == "commercial"

    assert c.post("/v1/streams", json={"name": "ut", "profile": "us.test_state.2026.v1"}).status_code == 201
    ev = {
        "type": "decision.finalized",
        "subject": "c1",
        "outcome": "deny",
        "actor": {"type": "system", "id": "e"},
    }
    assert c.post("/v1/streams/ut/events", json=ev).status_code == 201
    bad = dict(ev, subject="c2", outcome="partial")  # the pack's own allowed outcomes apply
    assert c.post("/v1/streams/ut/events", json=bad).status_code == 422
    report = c.get("/v1/streams/ut/report").json()["body"]["report"]
    assert report["profile_version"] == "2026.1" and report["profile_tier"] == "commercial"
    f = report["findings"][0]
    assert (f["rule"], f["count"], f["reference"]) == ("unreviewed_denial", 1, "Test Code 1.2(b)")


def test_register_profile_rejects_duplicates_and_non_profiles(clean_registry):
    with pytest.raises(ValueError):
        profiles.register_profile(Profile(name="generic.v1", description="dup"))
    with pytest.raises(TypeError):
        profiles.register_profile({"name": "not a profile"})


# ---------------------------------------------------------------- security
def test_oversized_bodies_are_refused_before_being_read(tmp_path):
    c, _, _ = make(tmp_path, max_body_bytes=10_000)
    assert c.post("/v1/streams", json={"name": "small", "profile": "generic.v1"}).status_code == 201
    big = b'{"x":"' + b"a" * 20_000 + b'"}'
    r = c.post("/v1/streams/small/events", content=big, headers={"content-type": "application/json"})
    assert r.status_code == 413
    # no Content-Length (chunked upload): still cut off once the limit is passed
    r = c.post(
        "/v1/streams/small/events",
        content=iter([big[:8000], big[8000:]]),
        headers={"content-type": "application/json"},
    )
    assert r.status_code == 413
    r = c.post(
        "/v1/streams/small/events",
        headers={"content-type": "application/json", "content-length": "abc"},
        content=b"{}",
    )
    assert r.status_code in (400, 413)
    ok = {"type": "decision.notified", "subject": "c1", "actor": {"type": "system", "id": "m"}}
    assert c.post("/v1/streams/small/events", json=ok).status_code == 201


def test_rate_limit_is_shared_across_server_processes(tmp_path):
    url = db_url(tmp_path, "shared")
    a, settings, key = make(
        tmp_path, database_url=url, rate_limit_per_minute=5, rate_limit_backend="database"
    )
    b = TestClient(create_app(settings), headers={"Authorization": f"Bearer {key}"})  # a second "process"
    codes = [(a if i % 2 else b).get("/v1/streams").status_code for i in range(7)]
    assert codes[:5] == [200] * 5 and codes[5:] == [429, 429]


def test_console_gets_strict_browser_security_headers(tmp_path):
    c, _, _ = make(tmp_path)
    r = c.get("/console/")
    assert r.status_code == 200
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY" and r.headers["cache-control"] == "no-store"
    api = c.get("/v1/profiles")
    assert api.headers["x-content-type-options"] == "nosniff"
