"""Regression tests for the December 2026 security review: each test pins one fixed hole."""

import hashlib
import json
import os
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from _db import db_url
from fastapi.testclient import TestClient
from sqlalchemy import delete
from sqlalchemy.orm import sessionmaker

from verdictlog import guard, service
from verdictlog import reviewers as R
from verdictlog import verifier as V
from verdictlog.api import create_app
from verdictlog.config import Settings
from verdictlog.db import make_engine
from verdictlog.keys import KeyRing
from verdictlog.models import Checkpoint, Record
from verdictlog.profiles import PRIOR_AUTH_V2, summarize
from verdictlog.schema import Event

ALL = ["events:write", "records:read", "checkpoints:write", "streams:admin", "reviewers:admin"]


def ago(minutes: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def ai(subject="case-1", **kw):
    return {
        "type": "decision.proposed",
        "subject": subject,
        "outcome": "deny",
        "actor": {"type": "ai", "id": "m", "model": "m", "model_version": "1"},
        **kw,
    }


@pytest.fixture
def world(tmp_path):
    settings = Settings(
        database_url=db_url(tmp_path), keys_dir=str(tmp_path / "keys"), checkpoint_interval_seconds=0
    )
    app = create_app(settings)
    S = sessionmaker(make_engine(settings.database_url), expire_on_commit=False)
    with S() as s:
        keys = {}
        for slug in ("acme", "other"):
            org = service.create_org(s, slug, slug.title())
            keys[slug] = service.create_api_key(s, org, ALL)
        s.commit()
    clients = {slug: TestClient(app, headers={"Authorization": f"Bearer {k}"}) for slug, k in keys.items()}
    for c in clients.values():
        c.post("/v1/streams", json={"name": "pa", "profile": "us.prior_auth.v2"})
    return {
        "app": app,
        "S": S,
        "keys": keys,
        "c": clients["acme"],
        "other": clients["other"],
        "tmp": tmp_path,
    }


# ---------------------------------------------------------------- input handling
@pytest.mark.parametrize(
    "event,secret",
    [
        (ai(attrs={"patient_name": "Maria Lopez"}), "Maria Lopez"),
        (ai(attrs={"note": "call 415-555-0134"}), "415-555-0134"),
        (ai(attrs={"dob": "1980-02-03"}), "1980-02-03"),
        (ai(reasons=["member is maria@example.com"]), "maria@example.com"),
        (ai(reasons=["ssn 123-45-6789"]), "123-45-6789"),
        (ai(subject="maria.lopez@example.com"), "maria.lopez@example.com"),
    ],
    ids=["name-field", "phone", "dob-field", "email", "ssn", "email-subject"],
)
def test_obvious_personal_data_is_refused(world, event, secret):
    r = world["c"].post("/v1/streams/pa/events", json=event)
    assert r.status_code == 422 and "personal" in r.text
    # The refusal must not echo the personal data back into the caller's logs.
    assert secret not in r.text and "input" not in r.json()["detail"][0]


def test_validation_errors_never_echo_the_request(world):
    r = world["c"].post(
        "/v1/streams/pa/events", json={"type": "decision.proposed", "subject": "Maria Lopez 1980"}
    )
    assert r.status_code == 422 and "Maria" not in r.text
    assert all(set(e) == {"type", "loc", "msg"} for e in r.json()["detail"])


def test_ordinary_attributes_still_pass(world):
    ok = ai(
        attrs={
            "jurisdiction": "CA",
            "license_number": "A10912",
            "npi": "1234567893",
            "treatment": "Diag Imag & Screen",
        }
    )
    assert world["c"].post("/v1/streams/pa/events", json=ok).status_code == 201


def test_impossible_and_future_dates_are_refused(world):
    r = world["c"].post("/v1/streams/pa/events", json=ai(occurred_at="2026-02-30T10:00:00Z"))
    assert r.status_code == 422 and "real date" in r.text
    future = (datetime.now(timezone.utc) + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    r = world["c"].post("/v1/streams/pa/events", json=ai(occurred_at=future))
    assert r.status_code == 422 and "future" in r.text
    assert world["c"].get("/v1/streams/pa/report").status_code == 200


def test_lone_surrogate_and_huge_numbers_get_422_not_500(world):
    c = world["c"]
    body = (
        '{"type":"decision.proposed","subject":"c2","outcome":"deny","reasons":["\\ud800"],'
        '"actor":{"type":"ai","id":"m","model":"m","model_version":"1"}}'
    )
    r = c.post("/v1/streams/pa/events", content=body, headers={"Content-Type": "application/json"})
    assert r.status_code == 422
    for path in (
        "/v1/streams/pa/records/99999999999999999999",
        "/v1/streams/pa/records?after=1000000000000000000000",
        "/v1/streams/pa/proofs/inclusion?seq=99999999999999999999",
    ):
        assert c.get(path).status_code == 422, path


def test_unparseable_expiry_never_crashes_the_report():
    k = R.ReviewerKey.generate()
    lic = R.license_check_event("ph-1", "CA", "A1", "active", "board")
    lic["attrs"]["expires_at"] = "not-a-date"
    ev = [
        R.enrollment_event("ph-1", k.public_hex, "physician", occurred_at=ago(120)),
        lic,
        ai(occurred_at=ago(10)),
        k.sign(
            {
                "type": "decision.reviewed",
                "subject": "case-1",
                "outcome": "deny",
                "duration_ms": 300_000,
                "occurred_at": ago(5),
                "actor": {"type": "human", "id": "ph-1", "role": "physician"},
            },
            "acme",
            "pa",
        ),
        {
            "type": "decision.finalized",
            "subject": "case-1",
            "outcome": "deny",
            "actor": {"type": "human", "id": "ph-1", "role": "physician"},
        },
    ]
    items = [
        {
            "seq": i,
            "received_at": ago(0),
            "org": "acme",
            "stream": "pa",
            "event": Event.model_validate(e).payload(),
        }
        for i, e in enumerate(ev, 1)
    ]
    f = {x["rule"]: x["subjects"] for x in summarize(PRIOR_AUTH_V2, items)["findings"]}
    assert f["unlicensed_reviewer"] == ["case-1"]  # unreadable expiry = not a current check


# ---------------------------------------------------------------- v2 rules can't be gamed
def items_for(*events, received=None):
    return [
        {
            "seq": i,
            "received_at": received or ago(0),
            "org": "acme",
            "stream": "pa",
            "event": Event.model_validate(e).payload(),
        }
        for i, e in enumerate(events, 1)
    ]


def test_signed_approve_does_not_cover_a_final_deny():
    k = R.ReviewerKey.generate()
    rv = k.sign(
        {
            "type": "decision.reviewed",
            "subject": "case-1",
            "outcome": "approve",
            "duration_ms": 300_000,
            "occurred_at": ago(5),
            "actor": {"type": "human", "id": "ph-1", "role": "physician"},
        },
        "acme",
        "pa",
    )
    fin = {
        "type": "decision.finalized",
        "subject": "case-1",
        "outcome": "deny",
        "actor": {"type": "human", "id": "dr-made-up", "role": "physician"},
    }
    rep = summarize(
        PRIOR_AUTH_V2,
        items_for(
            R.enrollment_event("ph-1", k.public_hex, "physician", occurred_at=ago(60)),
            ai(occurred_at=ago(10)),
            rv,
            fin,
        ),
    )
    f = {x["rule"]: x["subjects"] for x in rep["findings"]}
    assert f["final_contradicts_clinician"] == ["case-1"] and f["adverse_without_clinician"] == ["case-1"]


def test_missing_review_time_and_backdating_are_flagged():
    rv = {
        "type": "decision.reviewed",
        "subject": "case-1",
        "outcome": "deny",
        "occurred_at": ago(60 * 24 * 30),
        "actor": {"type": "human", "id": "ph-1", "role": "physician"},
    }
    fin = {
        "type": "decision.finalized",
        "subject": "case-1",
        "outcome": "deny",
        "actor": {"type": "human", "id": "ph-1", "role": "physician"},
    }
    f = {x["rule"]: x["subjects"] for x in summarize(PRIOR_AUTH_V2, items_for(ai(), rv, fin))["findings"]}
    assert f["review_time_missing"] == ["case-1"] and f["late_record"] == ["case-1"]


# ---------------------------------------------------------------- independent verifier
def run_verify(world, monkeypatch, *args, key="acme"):
    monkeypatch.setattr(httpx, "Client", lambda **kw: TestClient(world["app"]))
    return V.main(["--base", "http://testserver", "--stream", "pa", "--api-key", world["keys"][key], *args])


def test_verifier_happy_path_and_wrong_org(world, monkeypatch, capsys):
    for i in range(3):
        world["c"].post("/v1/streams/pa/events", json=ai(f"case-{i}"))
    world["c"].post("/v1/streams/pa/checkpoints")
    assert run_verify(world, monkeypatch) == 0
    assert "acme/pa" in capsys.readouterr().out
    assert run_verify(world, monkeypatch, "--org", "someone-else") == 1


def test_verifier_rejects_another_orgs_records(tmp_path):
    keys = KeyRing(tmp_path / "shared-key")
    recs = []
    prev = V.GENESIS
    for i in (1, 2):
        entry = {
            "v": 1,
            "org": "other",
            "stream": "pa",
            "seq": i,
            "received_at": ago(0),
            "prev_hash": prev,
            "key_id": keys.active.key_id,
            "event": Event.model_validate(ai()).payload(),
        }
        data = V.canonical(entry)
        h = hashlib.sha256(data).hexdigest()
        recs.append(
            {
                "entry": entry,
                "entry_hash": h,
                "leaf_hash": V._leaf(data).hex(),
                "key_id": keys.active.key_id,
                "signature": keys.sign(bytes.fromhex(h))[1],
            }
        )
        prev = h
    pub = {keys.active.key_id: keys.active.public_hex}
    assert V.check_records(recs, pub)[0]  # valid on its own...
    ok, _, err = V.check_records(recs, pub, "acme", "pa")  # ...but not acme's log
    assert not ok and "belongs to other/pa" in err


def test_verifier_fails_on_empty_and_truncated_logs(world, monkeypatch, capsys, tmp_path):
    assert run_verify(world, monkeypatch) == 1
    assert "no records" in capsys.readouterr().out
    assert run_verify(world, monkeypatch, "--allow-empty") == 0
    for i in range(4):
        world["c"].post("/v1/streams/pa/events", json=ai(f"case-{i}"))
    state = str(tmp_path / "state.json")
    assert run_verify(world, monkeypatch, "--state", state) == 0
    with world["S"]() as s:  # the operator quietly drops the last two records
        guard.remove(s.connection())  # (as the database owner, past the guard)
        s.execute(delete(Record).where(Record.seq > 2))
        s.execute(delete(Checkpoint))
        s.commit()
    assert run_verify(world, monkeypatch) == 0  # on its own, a shorter log still looks fine
    assert run_verify(world, monkeypatch, "--state", state) == 1
    assert "records dropped" in capsys.readouterr().out


def test_verifier_reports_http_errors_plainly(world, monkeypatch, capsys):
    monkeypatch.setattr(httpx, "Client", lambda **kw: TestClient(world["app"]))
    rc = V.main(["--base", "http://testserver", "--stream", "pa", "--api-key", "vl_000000000000_" + "x" * 30])
    assert rc == 2 and "answered 401" in capsys.readouterr().out


def test_checkpoint_check_refuses_other_kinds(world):
    world["c"].post("/v1/streams/pa/events", json=ai())
    rec = world["c"].get("/v1/streams/pa/records").json()["records"][0]
    keys = {k["key_id"]: k["public_key"] for k in world["c"].get("/v1/keys").json()["keys"]}
    as_cp = {"body": rec["entry"], "key_id": rec["key_id"], "signature": rec["signature"]}
    assert not V.check_checkpoint(as_cp, keys)


# ---------------------------------------------------------------- keys on disk
@pytest.mark.skipif(os.name != "posix", reason="file modes are POSIX")
def test_signing_keys_are_owner_only(tmp_path):
    ring = KeyRing(tmp_path / "keys")
    pem = next((tmp_path / "keys").glob("*.pem"))
    assert pem.stat().st_mode & 0o777 == 0o600 and (tmp_path / "keys").stat().st_mode & 0o777 == 0o700
    assert ring.active.key_id in pem.name


# ---------------------------------------------------------------- browser verifier
@pytest.mark.skipif(not shutil.which("node"), reason="needs Node.js")
def test_browser_verifier_fails_closed(tmp_path):
    """An unknown key or junk signature must be a failure in the console, never "can't check"."""
    script = tmp_path / "t.js"
    script.write_text(
        r"""
const fs = require("fs"), vm = require("vm");
const src = fs.readFileSync(process.argv[2], "utf8") + "\n" + fs.readFileSync(process.argv[3], "utf8");
const el = () => ({ addEventListener() {}, classList: { add() {}, remove() {} }, set innerHTML(v) {}, value: "" });
const ctx = { document: { getElementById: el }, location: { hash: "", pathname: "/", search: "" }, history: { replaceState() {} },
  sessionStorage: { getItem: () => null, setItem() {}, removeItem() {} }, localStorage: { getItem: () => null },
  window: { addEventListener() {} }, crypto: globalThis.crypto, TextEncoder, TextDecoder, atob, btoa, console, Uint8Array, setTimeout };
vm.createContext(ctx);
vm.runInContext(src + "\n;globalThis.__t = { edVerify, fmtTime };", ctx);
(async () => {
  const t = ctx.__t, msg = new Uint8Array(32);
  const supported = await t.edVerify("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", msg, "00".repeat(64));
  const out = { supported, unknown: await t.edVerify(undefined, msg, "00".repeat(64)),
                junkKey: await t.edVerify("zz", msg, "00".repeat(64)), time: t.fmtTime("<img src=x onerror=1>") };
  console.log(JSON.stringify(out));
})();
""",
        encoding="utf-8",
    )
    console_dir = Path(__file__).resolve().parent.parent / "verdictlog" / "console"
    out = json.loads(
        subprocess.run(
            ["node", str(script), str(console_dir / "verify-core.js"), str(console_dir / "app.js")],
            capture_output=True,
            text=True,
            timeout=60,
            check=True,
        ).stdout
    )
    if out["supported"] is None:
        pytest.skip("this Node has no Ed25519 in WebCrypto")
    assert out["supported"] is False and out["unknown"] is False and out["junkKey"] is False
    assert "<img" not in out["time"]


def test_demo_port_picker_skips_busy_ports():
    import socket

    from verdictlog.cli import _free_port

    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        port = busy.getsockname()[1]
        got = _free_port(port)
        assert got != port and port < got < port + 50
        assert _free_port(port, avoid={got}) not in (port, got)


def test_report_counts_outside_reviews_and_demo_has_overrides():
    from datetime import datetime, timezone

    from verdictlog.cli import _imr_demo_events
    from verdictlog.profiles import PROFILES, summarize

    loaded = datetime.now(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S.%fZ"
    )  # the demo loads every event at once
    items = [
        {"seq": i + 1, "event": e, "org": "demo", "stream": "ca-imr-cases", "received_at": loaded}
        for i, e in enumerate(_imr_demo_events())
    ]
    r = summarize(PROFILES["us.prior_auth.v2"], items)
    assert (r["external_reviews"], r["external_overturned"]) == (120, 81)  # the real 67.5% overturn rate
    assert r["human_overrides_of_ai"] == 8
    assert {f["rule"]: f["count"] for f in r["findings"] if f["count"]} == {
        "adverse_without_clinician": 2,
        "rubber_stamp": 2,
        "review_time_missing": 2,
        "not_notified": 2,
        "unsigned_review": 2,
        "no_evidence_viewed": 2,
    }
