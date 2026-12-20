"""Passkey (WebAuthn) reviewer signatures, state licence checks, the reviewers:admin
scope, the prepare endpoint, per-purpose fingerprints, and schema migrations."""

import base64
import hashlib
import json

import pytest
from _db import db_url
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from fastapi.testclient import TestClient
from sqlalchemy import inspect
from sqlalchemy.orm import sessionmaker

from verdictlog import reviewers as R
from verdictlog import service
from verdictlog import verifier as V
from verdictlog.api import create_app
from verdictlog.client import Fingerprinter
from verdictlog.config import Settings
from verdictlog.db import make_engine
from verdictlog.migrate import LEDGER, WITNESS, SchemaOutOfDate, current, ensure_schema, head
from verdictlog.models import Base
from verdictlog.profiles import PRIOR_AUTH_V2, summarize
from verdictlog.schema import Event

ORG, S = "acme", "pa"  # the org and stream a reviewer's signature is bound to
ALL = ["events:write", "records:read", "checkpoints:write", "streams:admin", "reviewers:admin"]


def make(tmp_path, scopes=ALL):
    settings = Settings(
        database_url=db_url(tmp_path), keys_dir=str(tmp_path / "keys"), checkpoint_interval_seconds=0
    )
    app = create_app(settings)
    with sessionmaker(make_engine(settings.database_url), expire_on_commit=False)() as s:
        org = service.create_org(s, "acme", "Acme")
        admin = service.create_api_key(s, org, ALL)
        key = service.create_api_key(s, org, scopes)
        s.commit()
    TestClient(app, headers={"Authorization": f"Bearer {admin}"}).post(
        "/v1/streams", json={"name": "pa", "profile": "us.prior_auth.v2"}
    )
    return TestClient(app, headers={"Authorization": f"Bearer {key}"})


def review(subject="case-1", rid="ph-101", out="deny", at="2026-12-01T10:00:00Z"):
    return {
        "type": "decision.reviewed",
        "subject": subject,
        "outcome": out,
        "duration_ms": 400_000,
        "occurred_at": at,
        "actor": {"type": "human", "id": rid, "role": "physician"},
    }


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def passkey_pair(rid="ph-101", **kw):
    pk = R.SoftwarePasskey(**kw)
    enr = Event.model_validate(pk.enrollment_event(rid, "physician")).payload()
    signed = Event.model_validate(pk.sign(review(rid=rid), ORG, S)).payload()
    return pk, enr, signed


# ---------------------------------------------------------------- WebAuthn checks
def test_passkey_signature_valid_and_bound_to_the_exact_decision():
    _pk, enr, signed = passkey_pair()
    assert R.attestation_problem(signed, ORG, S, enr["attrs"]) is None
    assert "challenge" in R.attestation_problem(dict(signed, outcome="approve"), ORG, S, enr["attrs"])
    assert "challenge" in R.attestation_problem(dict(signed, duration_ms=1), ORG, S, enr["attrs"])


def test_passkey_requires_user_verification():
    pk, enr, _ = passkey_pair()
    no_uv = Event.model_validate(pk.sign(review(), ORG, S, user_verified=False)).payload()
    assert "verif" in R.attestation_problem(no_uv, ORG, S, enr["attrs"])


def test_passkey_rejects_other_site_origin_credential_and_key():
    pk, enr, signed = passkey_pair()
    a = enr["attrs"]
    assert "RP ID" in R.attestation_problem(signed, ORG, S, dict(a, rp_id="evil.example"))
    assert "origin" in R.attestation_problem(signed, ORG, S, dict(a, origin="https://evil.example"))
    assert R.attestation_problem(signed, ORG, S, dict(a, credential_id_sha256="00" * 32))
    _other, other_enr, _ = passkey_pair()
    assert R.attestation_problem(signed, ORG, S, other_enr["attrs"])  # someone else's enrolled passkey
    # an assertion made for a different site, even with the right key
    evil = R.SoftwarePasskey(rp_id="evil.example", origin="https://evil.example")
    evil._key, evil.credential_id = pk._key, pk.credential_id
    assert R.attestation_problem(Event.model_validate(evil.sign(review(), ORG, S)).payload(), ORG, S, a)


def test_passkey_signature_tampering_inside_the_assertion():
    _pk, enr, signed = passkey_pair()
    att = signed["attestation"]
    cd = json.loads(base64.urlsafe_b64decode(att["client_data_json"] + "=="))
    for change in ({"type": "webauthn.create"}, {"crossOrigin": True}):
        bad = dict(att, client_data_json=b64(json.dumps(dict(cd, **change)).encode()))
        assert R.attestation_problem(dict(signed, attestation=bad), ORG, S, enr["attrs"])
    sig = bytearray(base64.urlsafe_b64decode(att["signature"] + "=="))
    sig[-1] ^= 1
    assert R.attestation_problem(
        dict(signed, attestation=dict(att, signature=b64(bytes(sig)))), ORG, S, enr["attrs"]
    )


# ---------------------------------------------------------------- through the API
def test_ledger_accepts_enrolled_passkey_and_rejects_bad_ones(tmp_path):
    c = make(tmp_path)
    pk = R.SoftwarePasskey()
    assert c.post("/v1/streams/pa/events", json=pk.enrollment_event("ph-101", "physician")).status_code == 201
    assert c.post("/v1/streams/pa/events", json=pk.sign(review(), ORG, S)).status_code == 201
    tampered = dict(pk.sign(review(subject="case-2"), ORG, S), outcome="approve")
    r = c.post("/v1/streams/pa/events", json=tampered)
    assert r.status_code == 422 and "challenge" in r.text
    r = c.post("/v1/streams/pa/events", json=pk.sign(review(subject="case-3"), ORG, S, user_verified=False))
    assert r.status_code == 422


def test_enrolment_and_credentials_need_reviewers_admin(tmp_path):
    c = make(tmp_path, scopes=["events:write", "records:read"])
    pk = R.SoftwarePasskey()
    assert c.post("/v1/streams/pa/events", json=pk.enrollment_event("ph-101", "physician")).status_code == 403
    lic = R.license_check_event("ph-101", "CA", "A1", "active", "ca-medical-board")
    assert c.post("/v1/streams/pa/events", json=lic).status_code == 403
    assert c.post("/v1/streams/pa/events/batch", json={"events": [{"event": lic}]}).status_code == 403
    assert c.post("/v1/streams/pa/events", json=review()).status_code == 201  # ordinary events still fine


def test_prepare_returns_the_exact_challenge(tmp_path):
    c = make(tmp_path)
    r = c.post("/v1/streams/pa/events/prepare", json=review())
    assert r.status_code == 200
    body = r.json()
    assert body["challenge"] == b64(R.review_challenge(body["event"], ORG, S))
    assert (body["org"], body["stream"]) == (ORG, S)
    assert c.get("/v1/streams/pa").json()["size"] == 0  # nothing was recorded
    pk = R.SoftwarePasskey()
    c.post("/v1/streams/pa/events", json=pk.enrollment_event("ph-101", "physician"))
    assert c.post("/v1/streams/pa/events", json=pk.sign(body["event"], ORG, S)).status_code == 201


def test_verifier_checks_passkeys_on_its_own(tmp_path):
    c = make(tmp_path)
    pk = R.SoftwarePasskey()
    c.post("/v1/streams/pa/events", json=pk.enrollment_event("ph-101", "physician"))
    c.post("/v1/streams/pa/events", json=pk.sign(review(), ORG, S))
    recs = c.get("/v1/streams/pa/records").json()["records"]
    assert V.check_review_signatures(recs) == (True, 1, None)
    bad = json.loads(json.dumps(recs))
    bad[1]["entry"]["event"]["outcome"] = "approve"
    ok, _, err = V.check_review_signatures(bad)
    assert not ok and "not for this decision" in err
    moved = json.loads(json.dumps(recs))
    moved[0]["entry"]["event"]["attrs"]["origin"] = "https://evil.example"
    assert not V.check_review_signatures(moved)[0]


# ---------------------------------------------------------------- state licence
def events_for(jurisdiction="CA", license_state="CA", status="active", expires="2028-06-30"):
    k = R.ReviewerKey.generate()
    ev = [
        R.enrollment_event("ph-101", k.public_hex, "physician", occurred_at="2026-11-01T00:00:00Z"),
        R.credential_event(
            "ph-101",
            "1234567893",
            {
                "found": True,
                "enumeration_type": "NPI-1",
                "status": "A",
                "response_sha256": "ab" * 32,
                "taxonomies": [],
            },
            source="test",
            checked_at=R.datetime(2026, 11, 30, tzinfo=R.timezone.utc),
        ),
        R.license_check_event(
            "ph-101",
            license_state,
            "A1",
            status,
            "test-board",
            license_expires=expires,
            checked_at=R.datetime(2026, 11, 30, tzinfo=R.timezone.utc),
        ),
        {
            "type": "decision.proposed",
            "subject": "case-1",
            "outcome": "deny",
            "attrs": {"jurisdiction": jurisdiction},
            "actor": {"type": "ai", "id": "pa", "model": "m", "model_version": "1"},
        },
        R.evidence_viewed_event(
            "case-1", "ph-101", "physician", {"notes": "cd" * 32}, occurred_at="2026-12-01T09:59:00Z"
        ),
        k.sign(review(), ORG, S),
        {
            "type": "decision.finalized",
            "subject": "case-1",
            "outcome": "deny",
            "actor": {"type": "human", "id": "ph-101", "role": "physician"},
        },
        {"type": "decision.notified", "subject": "case-1", "actor": {"type": "system", "id": "mailer"}},
    ]
    return [{"seq": i + 1, "event": Event.model_validate(e).payload()} for i, e in enumerate(ev)]


def findings(items):
    rep = summarize(
        PRIOR_AUTH_V2, [dict(it, received_at="2026-12-01T10:00:00Z", org=ORG, stream=S) for it in items]
    )
    return {f["rule"]: f["count"] for f in rep["findings"]}


@pytest.mark.parametrize(
    "kw,expect",
    [
        ({}, 0),
        ({"jurisdiction": "NV"}, 1),  # licensed in CA, case is in NV
        ({"status": "suspended"}, 1),
        ({"expires": "2026-11-01"}, 1),  # board says it expired before the check
    ],
)
def test_unlicensed_reviewer_rule(kw, expect):
    f = findings(events_for(**kw))
    assert f["unlicensed_reviewer"] == expect
    assert f["unsigned_review"] == 0 and f["uncredentialed_reviewer"] == 0 and f["no_evidence_viewed"] == 0


def test_license_event_shape():
    ev = R.license_check_event(
        "ph-1",
        "ca",
        "A1",
        "Active",
        "ca-medical-board",
        license_expires="2027-01-31",
        evidence_sha256="ef" * 32,
    )
    Event.model_validate(ev)
    assert ev["outcome"] == "verified" and ev["attrs"]["license_state"] == "CA"
    assert ev["attrs"]["expires_at"] <= "2027-02-01T00:00:00Z" and ev["evidence"]["board_record"] == "ef" * 32
    with pytest.raises(ValueError):
        R.license_check_event("ph-1", "California", "A1", "active", "x")


# ---------------------------------------------------------------- fingerprints
def test_fingerprints_are_separated_by_purpose():
    fp = Fingerprinter("a-test-secret-that-is-at-least-32-bytes")
    a, b, plain = (
        fp.digest("member-88231", "member_id"),
        fp.digest("member-88231", "claim_id"),
        fp.digest("member-88231"),
    )
    assert len({a, b, plain}) == 3 and a == fp.digest("member-88231", "member_id")
    assert fp.key_for("member_id") != fp.key_for("claim_id")
    with pytest.raises(ValueError):
        fp.digest("x", "Not A Purpose!")


# ---------------------------------------------------------------- migrations
@pytest.mark.parametrize("target", [LEDGER, WITNESS], ids=["ledger", "witness"])
def test_migrations_produce_exactly_the_models(tmp_path, target):
    engine = make_engine(db_url(tmp_path, target.name))
    assert ensure_schema(engine, target) == "created"
    assert current(engine, target) == head(target)
    with engine.connect() as conn:
        diff = compare_metadata(
            MigrationContext.configure(conn, opts={"version_table": target.version_table}), target.metadata()
        )
    assert diff == [], diff
    assert ensure_schema(engine, target) == "current"


def _v01_tables():
    """The tables 0.1 had (later migrations added the rest)."""
    return [t for name, t in Base.metadata.tables.items() if name not in ("merkle_nodes", "timestamps")]


def test_legacy_database_is_adopted_or_refused(tmp_path):
    engine = make_engine(db_url(tmp_path, "legacy"))
    Base.metadata.create_all(engine, tables=_v01_tables())  # how 0.1 created its tables
    assert current(engine, LEDGER) is None
    with pytest.raises(SchemaOutOfDate):
        ensure_schema(engine, LEDGER, auto_upgrade=False)
    assert ensure_schema(engine, LEDGER) == "adopted"
    assert current(engine, LEDGER) == head(LEDGER)
    assert LEDGER.version_table in inspect(engine).get_table_names()


def test_server_refuses_to_start_on_old_schema_without_auto_migrate(tmp_path):
    url = db_url(tmp_path, "old")
    Base.metadata.create_all(make_engine(url), tables=_v01_tables())
    with pytest.raises(SchemaOutOfDate):
        create_app(
            Settings(
                database_url=url,
                keys_dir=str(tmp_path / "k"),
                auto_migrate=False,
                checkpoint_interval_seconds=0,
            )
        )


def test_hashing_helper_matches_spec():
    # the passkey challenge is SHA-256 over the same bytes an Ed25519 reviewer signs
    ev = Event.model_validate(review()).payload()
    assert R.review_challenge(ev, ORG, S) == hashlib.sha256(R.review_signing_bytes(ev, ORG, S)).digest()
    assert R.review_signing_bytes(ev, ORG, S).startswith(b"verdictlog.review/v2\nacme/pa\n")
