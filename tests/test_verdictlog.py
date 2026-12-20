import hashlib
import json

import pytest
from _db import db_url
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from verdictlog import guard, merkle, service
from verdictlog import verifier as V
from verdictlog.api import create_app
from verdictlog.config import Settings
from verdictlog.db import make_engine
from verdictlog.keys import KeyRing
from verdictlog.models import Base, Record


# ---------- Merkle: brute force against the independent verifier ----------
def _leaves(n):
    return [merkle.leaf_hash(f"entry-{i}".encode()) for i in range(n)]


def test_merkle_roots_and_proofs_agree_with_independent_verifier():
    for n in range(1, 34):
        leaves = _leaves(n)
        root = merkle.root(leaves)
        assert V.merkle_root(leaves) == root
        for i in range(n):
            proof = merkle.inclusion_proof(i, leaves)
            assert merkle.verify_inclusion(i, n, leaves[i], proof, root)
            assert V.verify_inclusion(i, n, leaves[i], proof, root)
            assert not V.verify_inclusion(i, n, leaves[(i + 1) % n], proof, root) or n == 1
        for m in range(1, n + 1):
            cproof = merkle.consistency_proof(m, leaves)
            old = merkle.root(leaves[:m])
            assert merkle.verify_consistency(m, n, old, root, cproof)
            assert V.verify_consistency(m, n, old, root, cproof)
            if m < n:
                assert not V.verify_consistency(m, n, hashlib.sha256(b"x").digest(), root, cproof)


# ---------- API fixtures ----------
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
        full = service.create_api_key(
            s, org, ["events:write", "records:read", "checkpoints:write", "streams:admin"]
        )
        read = service.create_api_key(s, org, ["records:read"])
        other = service.create_org(s, "other", "Other Co")
        other_key = service.create_api_key(s, other, ["records:read", "streams:admin", "events:write"])
        s.commit()
    c = TestClient(app)
    H = lambda k: {"Authorization": f"Bearer {k}"}
    r = c.post("/v1/streams", json={"name": "prior-auth", "profile": "us.prior_auth.v1"}, headers=H(full))
    assert r.status_code == 201, r.text
    return {"c": c, "H": H, "full": full, "read": read, "other": other_key, "S": S, "settings": settings}


def ai_deny(subject="case-1", version="2.4"):
    return {
        "type": "decision.proposed",
        "subject": subject,
        "actor": {"type": "ai", "id": "pa-agent", "model": "pa-model", "model_version": version},
        "outcome": "deny",
        "policy": {"id": "LS-MRI", "version": "3"},
        "confidence": "0.88",
        "evidence": {"inputs": "a" * 64},
    }


def review(subject="case-1", role="physician", outcome="deny", ms=300_000):
    return {
        "type": "decision.reviewed",
        "subject": subject,
        "actor": {"type": "human", "id": "dr-1", "role": role},
        "outcome": outcome,
        "duration_ms": ms,
    }


def final(subject="case-1", outcome="deny", by="human"):
    return {
        "type": "decision.finalized",
        "subject": subject,
        "actor": {
            "type": by,
            "id": "dr-1" if by == "human" else "engine",
            **({"role": "physician"} if by == "human" else {}),
        },
        "outcome": outcome,
    }


def notice(subject="case-1"):
    return {"type": "decision.notified", "subject": subject, "actor": {"type": "system", "id": "mailer"}}


def keys_of(c):
    return {k["key_id"]: k["public_key"] for k in c.get("/v1/keys").json()["keys"]}


# ---------- API behaviour ----------
def test_append_idempotency_and_validation(env):
    c, H, k = env["c"], env["H"], env["full"]
    r1 = c.post("/v1/streams/prior-auth/events", json=ai_deny(), headers={**H(k), "Idempotency-Key": "abc"})
    assert r1.status_code == 201
    r2 = c.post("/v1/streams/prior-auth/events", json=ai_deny(), headers={**H(k), "Idempotency-Key": "abc"})
    assert r2.status_code == 200 and r2.json() == r1.json()
    r3 = c.post(
        "/v1/streams/prior-auth/events", json=ai_deny("case-2"), headers={**H(k), "Idempotency-Key": "abc"}
    )
    assert r3.status_code == 409
    bad_outcome = dict(ai_deny(), outcome="maybe")
    assert c.post("/v1/streams/prior-auth/events", json=bad_outcome, headers=H(k)).status_code == 422
    float_conf = dict(ai_deny(), confidence=0.5)
    assert c.post("/v1/streams/prior-auth/events", json=float_conf, headers=H(k)).status_code == 422
    no_model = dict(ai_deny(), actor={"type": "ai", "id": "x"})
    assert c.post("/v1/streams/prior-auth/events", json=no_model, headers=H(k)).status_code == 422
    extra = dict(ai_deny(), patient_name="Jane")
    assert c.post("/v1/streams/prior-auth/events", json=extra, headers=H(k)).status_code == 422
    assert c.get("/v1/streams/prior-auth", headers=H(k)).json()["size"] == 1  # failed requests wrote nothing


def test_batch_is_atomic(env):
    c, H, k = env["c"], env["H"], env["full"]
    good = {"events": [{"event": ai_deny("b1")}, {"event": review("b1")}]}
    assert c.post("/v1/streams/prior-auth/events/batch", json=good, headers=H(k)).status_code == 201
    bad = {"events": [{"event": ai_deny("b2")}, {"event": dict(review("b2"), outcome="maybe")}]}
    assert c.post("/v1/streams/prior-auth/events/batch", json=bad, headers=H(k)).status_code == 422
    assert c.get("/v1/streams/prior-auth", headers=H(k)).json()["size"] == 2


def test_auth_scopes_and_tenant_isolation(env):
    c, H = env["c"], env["H"]
    assert c.get("/v1/streams/prior-auth").status_code == 401
    assert c.post("/v1/streams/prior-auth/events", json=ai_deny(), headers=H(env["read"])).status_code == 403
    assert c.get("/v1/streams/prior-auth", headers=H(env["other"])).status_code == 404
    assert c.post("/v1/streams/prior-auth/events", json=ai_deny(), headers=H(env["other"])).status_code == 404
    assert c.get("/v1/streams/prior-auth", headers=H("vl_000000000000_" + "x" * 30)).status_code == 401


def test_checkpoints_proofs_and_independent_verification(env):
    c, H, k = env["c"], env["H"], env["full"]
    for i in range(5):
        c.post("/v1/streams/prior-auth/events", json=ai_deny(f"c{i}"), headers=H(k))
    cp1 = c.post("/v1/streams/prior-auth/checkpoints", headers=H(k)).json()
    for i in range(5, 12):
        c.post("/v1/streams/prior-auth/events", json=ai_deny(f"c{i}"), headers=H(k))
    cp2 = c.post("/v1/streams/prior-auth/checkpoints", headers=H(k)).json()
    keys = keys_of(c)
    records = c.get("/v1/streams/prior-auth/records", headers=H(k)).json()["records"]
    assert V.check_records(records, keys) == (True, 12, None)
    assert V.check_checkpoint(cp2, keys) and V.check_checkpoint_matches(cp2, records)
    for seq in (1, 5, 12):
        proof = c.get("/v1/streams/prior-auth/proofs/inclusion", params={"seq": seq}, headers=H(k)).json()
        assert V.check_inclusion(proof, keys)
    old = c.get(
        "/v1/streams/prior-auth/proofs/inclusion", params={"seq": 3, "tree_size": 5}, headers=H(k)
    ).json()
    assert V.check_inclusion(old, keys) and old["checkpoint"] == cp1
    cons = c.get(
        "/v1/streams/prior-auth/proofs/consistency", params={"old": 5, "new": 12}, headers=H(k)
    ).json()
    assert V.check_consistency(cons, keys)
    # a forged proof fails
    forged = dict(cons, proof=[*cons["proof"][:-1], "00" * 32])
    assert not V.check_consistency(forged, keys)


def test_tampering_is_detected_by_verifier_and_report(env):
    c, H, k, S = env["c"], env["H"], env["full"], env["S"]
    c.post(
        "/v1/streams/prior-auth/events/batch",
        headers=H(k),
        json={
            "events": [{"event": ai_deny("t1")}, {"event": final("t1", by="system")}, {"event": notice("t1")}]
        },
    )
    c.post("/v1/streams/prior-auth/checkpoints", headers=H(k))
    with S() as s:  # insider rewrites the system denial as a human one
        guard.remove(s.connection())  # an insider with database-owner rights can drop the guard first
        row = s.query(Record).filter(Record.seq == 2).one()
        entry = json.loads(row.entry_json)
        entry["event"]["actor"] = {"type": "human", "id": "dr-1", "role": "physician"}
        row.entry_json = json.dumps(entry, sort_keys=True, separators=(",", ":"))
        s.commit()
    records = c.get("/v1/streams/prior-auth/records", headers=H(k)).json()["records"]
    ok, n, err = V.check_records(records, keys_of(c))
    assert not ok and n == 1 and "does not match its hash" in err
    rep = c.get("/v1/streams/prior-auth/report", headers=H(k)).json()["body"]["report"]
    assert rep["verified"] is False and rep["records_verified"] == 1


def test_prior_auth_report_findings(env):
    c, H, k = env["c"], env["H"], env["full"]
    ev = []
    ev += [ai_deny("ok"), review("ok"), final("ok"), notice("ok")]  # clean
    ev += [ai_deny("auto"), final("auto", by="system"), notice("auto")]  # no clinician
    ev += [ai_deny("ops"), review("ops", role="non_clinical"), final("ops"), notice("ops")]
    ev += [ai_deny("fast"), review("fast", ms=20_000), final("fast"), notice("fast")]
    ev += [ai_deny("quiet"), review("quiet", outcome="approve"), final("quiet", outcome="approve")]
    c.post("/v1/streams/prior-auth/events/batch", headers=H(k), json={"events": [{"event": e} for e in ev]})
    body = c.get("/v1/streams/prior-auth/report", headers=H(k)).json()
    rep = body["body"]["report"]
    f = {x["rule"]: x["subjects"] for x in rep["findings"]}
    assert rep["verified"] and f["adverse_without_clinician"] == ["auto", "ops"]
    assert (
        f["non_clinical_reviewer"] == ["ops"]
        and f["rubber_stamp"] == ["fast"]
        and f["not_notified"] == ["quiet"]
    )
    assert rep["human_overrides_of_ai"] == 1
    keys = keys_of(c)
    assert V._sig_ok(
        keys[body["key_id"]], hashlib.sha256(V.canonical(body["body"])).digest(), body["signature"]
    )


def test_key_rotation_keeps_old_records_verifiable(env):
    c, H, k, settings = env["c"], env["H"], env["full"], env["settings"]
    c.post("/v1/streams/prior-auth/events", json=ai_deny("r1"), headers=H(k))
    KeyRing(settings.keys_dir).rotate()
    app2 = create_app(settings)  # restart picks up the new key
    c2 = TestClient(app2)
    c2.post("/v1/streams/prior-auth/events", json=ai_deny("r2"), headers=H(k))
    records = c2.get("/v1/streams/prior-auth/records", headers=H(k)).json()["records"]
    assert records[0]["key_id"] != records[1]["key_id"]
    assert V.check_records(records, keys_of(c2)) == (True, 2, None)


def test_rate_limit(tmp_path):
    settings = Settings(
        database_url=db_url(tmp_path, "r"),
        keys_dir=str(tmp_path / "k"),
        checkpoint_interval_seconds=0,
        rate_limit_per_minute=3,
    )
    app = create_app(settings)
    S = sessionmaker(make_engine(settings.database_url))
    with S() as s:
        key = service.create_api_key(s, service.create_org(s, "rl", "RL"), ["records:read"])
        s.commit()
    c = TestClient(app)
    codes = [c.get("/v1/streams", headers={"Authorization": f"Bearer {key}"}).status_code for _ in range(4)]
    assert codes == [200, 200, 200, 429]


def test_console_is_served_and_demo_command_sets_up(tmp_path):
    from verdictlog.cli import main

    assert main(["demo", "--no-serve", "--dir", str(tmp_path / "demo")]) == 0
    settings = Settings(
        database_url=f"sqlite:///{tmp_path / 'demo' / 'demo.db'}",
        keys_dir=str(tmp_path / "demo" / "keys"),
        checkpoint_interval_seconds=0,
    )
    c = TestClient(create_app(settings))
    assert c.get("/", follow_redirects=False).headers["location"] == "/console/"
    page = c.get("/console/")
    assert page.status_code == 200 and "Verdictlog console" in page.text
    assert c.get("/console/app.js").status_code == 200
    S = sessionmaker(make_engine(settings.database_url))
    with S() as s:
        from verdictlog.models import Org

        org = s.query(Org).filter_by(slug="demo").one()
        key = service.create_api_key(s, org, ["records:read"])
        s.commit()
    rep = c.get("/v1/streams/prior-auth/report", headers={"Authorization": f"Bearer {key}"}).json()["body"][
        "report"
    ]
    f = {x["rule"]: x["count"] for x in rep["findings"]}
    assert rep["profile"] == "us.prior_auth.v2" and rep["verified"] and f["adverse_without_clinician"] == 2
    assert f["rubber_stamp"] == 2 and f["not_notified"] == 1 and f["unsigned_review"] == 1
    assert f["uncredentialed_reviewer"] == 1 and f["no_evidence_viewed"] == 1 and rep["signed_reviews"] == 14
    assert (
        f["unlicensed_reviewer"] == 1
        and "case-1008" in next(x for x in rep["findings"] if x["rule"] == "unlicensed_reviewer")["subjects"]
    )


def test_cli_version(capsys):
    import pytest

    from verdictlog import __version__
    from verdictlog.cli import main

    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])
    assert exit_info.value.code == 0 and capsys.readouterr().out.strip() == f"verdictlog {__version__}"
