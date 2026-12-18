"""Proof of clinical review: reviewer signatures, credential checks, evidence viewed."""

import functools
import json
import operator
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from _db import db_url
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from verdictlog import reviewers as R
from verdictlog import service
from verdictlog import verifier as V
from verdictlog.api import create_app
from verdictlog.config import Settings
from verdictlog.db import make_engine
from verdictlog.models import Base
from verdictlog.profiles import PRIOR_AUTH_V2, summarize
from verdictlog.schema import Event

ORG, S = "acme", "pa"  # the org and stream a reviewer's signature is bound to
_ago = lambda minutes: (datetime.now(timezone.utc) - timedelta(minutes=minutes)).strftime(
    "%Y-%m-%dT%H:%M:%SZ"
)
RECENT, JUST_BEFORE = _ago(60), _ago(61)  # recent, so the late_record rule stays quiet


def make(tmp_path):
    settings = Settings(
        database_url=db_url(tmp_path), keys_dir=str(tmp_path / "keys"), checkpoint_interval_seconds=0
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
    c = TestClient(app, headers={"Authorization": f"Bearer {key}"})
    assert c.post("/v1/streams", json={"name": "pa", "profile": "us.prior_auth.v2"}).status_code in (200, 201)
    return c


def review(subject="case-1", rid="ph-101", out="deny", ms=400_000, at=RECENT):
    return {
        "type": "decision.reviewed",
        "subject": subject,
        "outcome": out,
        "duration_ms": ms,
        "occurred_at": at,
        "actor": {"type": "human", "id": rid, "role": "physician"},
    }


def ai_deny(subject="case-1"):
    return {
        "type": "decision.proposed",
        "subject": subject,
        "outcome": "deny",
        "actor": {"type": "ai", "id": "pa-agent", "model": "m", "model_version": "1"},
    }


def final(subject="case-1", out="deny"):
    return {
        "type": "decision.finalized",
        "subject": subject,
        "outcome": out,
        "actor": {"type": "human", "id": "dr-1", "role": "physician"},
    }


def notice(subject="case-1"):
    return {"type": "decision.notified", "subject": subject, "actor": {"type": "system", "id": "mailer"}}


GOOD_LOOKUP = {
    "found": True,
    "enumeration_type": "NPI-1",
    "status": "A",
    "response_sha256": "ab" * 32,
    "taxonomies": [{"code": "207R00000X", "primary": True, "state": "CA", "license": "A12345"}],
}


# ---------------------------------------------------------------- signatures
def test_sign_and_verify_round_trip_and_tamper():
    k = R.ReviewerKey.generate()
    signed = k.sign(review(), ORG, S)
    payload = Event.model_validate(signed).payload()
    assert R.verify_attestation(payload, ORG, S)
    assert not R.verify_attestation(dict(payload, outcome="approve"), ORG, S)  # changed decision
    assert not R.verify_attestation(dict(payload, duration_ms=1), ORG, S)  # changed review time
    other = R.ReviewerKey.generate()
    forged = dict(payload, attestation=dict(payload["attestation"], key=other.public_hex))
    assert not R.verify_attestation(forged, ORG, S)  # someone else's key
    with pytest.raises(ValueError):
        k.sign({k2: v for k2, v in review().items() if k2 != "occurred_at"}, ORG, S)  # must be timed


def test_schema_rules_for_new_event_types():
    with pytest.raises(ValueError):  # signature on a non-review event
        Event.model_validate(dict(ai_deny(), attestation={"key": "a" * 64, "sig": "b" * 128}))
    with pytest.raises(ValueError):  # evidence viewed needs evidence
        Event.model_validate(
            {
                "type": "review.evidence_viewed",
                "subject": "c",
                "actor": {"type": "human", "id": "ph-1", "role": "physician"},
            }
        )
    with pytest.raises(ValueError):  # enrolment needs a public key
        Event.model_validate(
            {
                "type": "reviewer.enrolled",
                "subject": "ph-1",
                "actor": {"type": "system", "id": "x"},
                "attrs": {"role": "physician"},
            }
        )
    with pytest.raises(ValueError):  # credential outcome
        Event.model_validate(
            {
                "type": "credential.verified",
                "subject": "ph-1",
                "outcome": "deny",
                "actor": {"type": "system", "id": "x"},
                "attrs": {"source": "nppes"},
            }
        )


def test_ledger_accepts_good_signature_and_rejects_bad(tmp_path):
    c = make(tmp_path)
    k = R.ReviewerKey.generate()
    good = k.sign(review(), ORG, S)
    r = c.post("/v1/streams/pa/events", json=good)  # nobody enrolled this key for ph-101 yet
    assert r.status_code == 422 and "no key is enrolled" in r.text
    assert (
        c.post(
            "/v1/streams/pa/events", json=R.enrollment_event("ph-101", k.public_hex, "physician")
        ).status_code
        == 201
    )
    assert c.post("/v1/streams/pa/events", json=good).status_code == 201
    r = c.post("/v1/streams/pa/events", json=good)  # the same signed review again: a replay
    assert r.status_code == 409 and "already recorded" in r.text
    other = k.sign(review("case-9"), ORG, "another-stream")
    r = c.post("/v1/streams/pa/events", json=other)  # signed for a different log
    assert r.status_code == 422 and "signature" in r.text
    bad = dict(good, outcome="approve")  # signature no longer matches
    r = c.post("/v1/streams/pa/events", json=bad)
    assert r.status_code == 422 and "signature" in r.text


# ---------------------------------------------------------------- rules
def test_v2_rules_catch_each_gap(tmp_path):
    c = make(tmp_path)
    k1, k2 = R.ReviewerKey.generate(), R.ReviewerKey.generate()
    fp = "cd" * 32
    viewed = lambda s, rid: R.evidence_viewed_event(
        s, rid, "physician", {"clinical_notes": fp}, occurred_at=JUST_BEFORE
    )
    ev = [
        R.enrollment_event("ph-101", k1.public_hex, "physician"),
        R.enrollment_event("ph-102", k2.public_hex, "physician"),
        R.credential_event("ph-101", "1234567893", GOOD_LOOKUP, license_state="CA"),
        R.credential_event("ph-102", "1234567893", dict(GOOD_LOOKUP, status="D")),  # deactivated NPI
        R.license_check_event("ph-101", "CA", "A12345", "active", "ca-medical-board"),
        R.license_check_event("ph-102", "CA", "A67890", "active", "ca-medical-board"),
    ]
    # clean: signed, credentialed, viewed evidence
    ev += [ai_deny("ok"), viewed("ok", "ph-101"), k1.sign(review("ok"), ORG, S), final("ok"), notice("ok")]
    # unsigned review
    ev += [
        ai_deny("unsigned"),
        viewed("unsigned", "ph-101"),
        review("unsigned"),
        final("unsigned"),
        notice("unsigned"),
    ]
    # reviewer whose credential check failed
    ev += [
        ai_deny("badcred"),
        viewed("badcred", "ph-102"),
        k2.sign(review("badcred", rid="ph-102"), ORG, S),
        final("badcred"),
        notice("badcred"),
    ]
    # opened nothing before deciding
    ev += [ai_deny("blind"), k1.sign(review("blind"), ORG, S), final("blind"), notice("blind")]
    assert c.post("/v1/streams/pa/events/batch", json={"events": [{"event": e} for e in ev]}).status_code in (
        200,
        201,
    )
    # signed with a key that is not this reviewer's (k2 belongs to ph-102): refused at the door
    r = c.post("/v1/streams/pa/events", json=k2.sign(review("wrongkey"), ORG, S))
    assert r.status_code == 422 and "not enrolled" in r.text
    rep = c.get("/v1/streams/pa/report").json()["body"]["report"]
    f = {x["rule"]: x["subjects"] for x in rep["findings"]}
    assert rep["verified"] and rep["profile"] == "us.prior_auth.v2"
    assert f["unsigned_review"] == ["unsigned"]
    assert f["uncredentialed_reviewer"] == ["badcred"]
    assert f["no_evidence_viewed"] == ["blind"]
    assert f["unlicensed_reviewer"] == []
    assert "ok" not in functools.reduce(operator.iadd, f.values(), [])
    assert rep["signed_reviews"] == 3 and rep["reviews"] == 4 and rep["enrolled_reviewers"] == 2
    assert rep["subjects"] == 4  # reviewer and credential events are not cases


def test_expired_credential_counts_as_missing():
    k = R.ReviewerKey.generate()
    from datetime import datetime, timezone

    old = R.credential_event(
        "ph-101",
        "1234567893",
        GOOD_LOOKUP,
        valid_days=30,
        checked_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    ev = [
        R.enrollment_event("ph-101", k.public_hex, "physician"),
        old,
        ai_deny("late"),
        R.evidence_viewed_event("late", "ph-101", "physician", {"notes": "ef" * 32}),
        k.sign(review("late", at="2026-12-01T10:00:00Z"), ORG, S),
        final("late"),
        notice("late"),
    ]
    items = [
        {
            "seq": i,
            "received_at": "2026-12-01T10:00:00Z",
            "org": ORG,
            "stream": S,
            "event": Event.model_validate(e).payload(),
        }
        for i, e in enumerate(ev, 1)
    ]
    f = {x["rule"]: x["subjects"] for x in summarize(PRIOR_AUTH_V2, items)["findings"]}
    assert f["uncredentialed_reviewer"] == ["late"] and f["unsigned_review"] == []


# ---------------------------------------------------------------- independent verifier
def test_verifier_checks_reviewer_signatures_independently(tmp_path):
    c = make(tmp_path)
    k = R.ReviewerKey.generate()
    for e in [R.enrollment_event("ph-101", k.public_hex, "physician"), k.sign(review(), ORG, S)]:
        assert c.post("/v1/streams/pa/events", json=e).status_code in (200, 201)
    recs = c.get("/v1/streams/pa/records").json()["records"]
    keys = {x["key_id"]: x["public_key"] for x in c.get("/v1/keys").json()["keys"]}
    assert V.check_records(recs, keys)[0]
    assert V.check_review_signatures(recs) == (True, 1, None)
    # a review signed by a key that was never enrolled for that reviewer
    # (the ledger refuses these now, so build the record by hand: the verifier must not rely on that)
    stranger = R.ReviewerKey.generate()
    forged = {"entry": {"seq": 3, "org": ORG, "stream": S, "event": stranger.sign(review("case-2"), ORG, S)}}
    ok, _n, err = V.check_review_signatures([*recs, forged])
    assert not ok and "not enrolled" in err
    # a doctored review (signature check on its own, chain aside)
    doctored = json.loads(json.dumps(recs[:2]))
    doctored[1]["entry"]["event"]["outcome"] = "approve"
    assert not V.check_review_signatures(doctored)[0]


# ---------------------------------------------------------------- NPI registry
def test_npi_check_digit():
    assert R.npi_is_valid("1234567893")  # CMS's published example
    assert not R.npi_is_valid("1234567890")
    assert not R.npi_is_valid("123456789")
    assert not R.npi_is_valid("3234567893")  # must start with 1 or 2


def _registry(payload):
    return httpx.MockTransport(lambda req: httpx.Response(200, json=payload))


def test_lookup_npi_and_credential_event():
    payload = {
        "result_count": 1,
        "results": [
            {
                "number": "1234567893",
                "enumeration_type": "NPI-1",
                "basic": {"status": "A"},
                "taxonomies": [
                    {
                        "code": "207R00000X",
                        "desc": "Internal Medicine",
                        "primary": True,
                        "state": "CA",
                        "license": "A12345",
                    }
                ],
            }
        ],
    }
    lk = R.lookup_npi("1234567893", transport=_registry(payload))
    assert lk["found"] and lk["status"] == "A" and len(lk["response_sha256"]) == 64
    ok = R.credential_event("ph-101", "1234567893", lk, license_state="CA")
    assert ok["outcome"] == "verified" and ok["attrs"]["taxonomy"] == "207R00000X"
    assert ok["evidence"]["registry_response"] == lk["response_sha256"]
    Event.model_validate(ok)
    wrong_state = R.credential_event("ph-101", "1234567893", lk, license_state="TX")
    assert wrong_state["outcome"] == "failed" and wrong_state["reasons"] == ["no_license_listed_for_tx"]
    missing = R.lookup_npi("1234567893", transport=_registry({"result_count": 0, "results": []}))
    assert R.credential_event("ph-101", "1234567893", missing)["reasons"] == ["npi_not_found"]
    org = R.lookup_npi(
        "1234567893",
        transport=_registry({"results": [dict(payload["results"][0], enumeration_type="NPI-2")]}),
    )
    assert "not_an_individual_provider" in R.credential_event("x", "1234567893", org)["reasons"]
    assert R.lookup_npi("1234567890")["error"]  # bad check digit: no network call
