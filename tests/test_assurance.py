"""Tamper resistance beyond the hash chain: review time measured on the ledger's clock, the
self-check alarm, the append-only guard, signed receipts, checkpoints soon after writes, and the
insider-rewrite demo."""

import hashlib
import hmac
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from _db import PG, db_url
from fastapi.testclient import TestClient
from sqlalchemy import delete, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import sessionmaker

from verdictlog import guard, merkle, service
from verdictlog import verifier as V
from verdictlog.api import create_app
from verdictlog.canonical import canonical_bytes
from verdictlog.client import Verdictlog
from verdictlog.config import Settings
from verdictlog.db import make_engine
from verdictlog.keys import KeyRing
from verdictlog.migrate import LEDGER, ensure_schema
from verdictlog.models import Checkpoint, Cosignature, Record, Stream
from verdictlog.profiles import PROFILES, summarize
from verdictlog.selfcheck import verify_stream_records

ALL = ["events:write", "records:read", "checkpoints:write", "streams:admin", "reviewers:admin"]
T0 = datetime(2026, 12, 1, 15, 0, tzinfo=timezone.utc)


def ts(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def ai(subject, **kw):
    return dict(
        {
            "type": "decision.proposed",
            "subject": subject,
            "outcome": "deny",
            "actor": {"type": "ai", "id": "agent", "model": "m", "model_version": "1"},
        },
        **kw,
    )


DOC = {"type": "human", "id": "dr-1", "role": "physician"}


# ---------------------------------------------------------------- review time on the ledger's clock
def case(subject, view_s, review_s, claimed_ms, live=True, start=T0):
    """Items for one denial: AI proposes, dr-1 opens evidence at view_s, reviews at review_s (seconds after
    start). Sent live, the ledger receives each when it happens; otherwise three hours later."""
    lag = timedelta(0) if live else timedelta(hours=3)
    steps = [
        (0, ai(subject)),
        (
            view_s,
            {"type": "review.evidence_viewed", "subject": subject, "actor": DOC, "evidence": {"n": "a" * 64}},
        ),
        (
            review_s,
            dict(
                {"type": "decision.reviewed", "subject": subject, "outcome": "deny", "actor": DOC},
                **({"duration_ms": claimed_ms} if claimed_ms is not None else {}),
            ),
        ),
        (review_s + 1, {"type": "decision.finalized", "subject": subject, "outcome": "deny", "actor": DOC}),
        (
            review_s + 2,
            {"type": "decision.notified", "subject": subject, "actor": {"type": "system", "id": "m"}},
        ),
    ]
    out = []
    for sec, ev in steps:
        at = start + timedelta(seconds=sec)
        out.append((dict(ev, occurred_at=ts(at)), ts(at + lag)))
    return out


def report_of(*cases):
    items = [
        {"seq": i, "event": ev, "received_at": rec, "org": "o", "stream": "s"}
        for i, (ev, rec) in enumerate([x for c in cases for x in c], start=1)
    ]
    r = summarize(PROFILES["us.prior_auth.v2"], items)
    return r, {f["rule"]: f["subjects"] for f in r["findings"]}


def test_ledger_times_live_reviews_and_flags_inflated_claims():
    r, f = report_of(
        case("honest", 0, 300, 300_000),  # 5 min seen, 5 min claimed
        case("inflated", 0, 10, 480_000),  # 10 s seen, 8 min claimed
        case("uploaded-later", 0, 10, 480_000, live=False),  # can't be timed: goes by the claim
        case("no-claim", 0, 240, None),
    )  # no duration_ms, but the ledger timed it
    assert f["review_time_unsupported"] == ["inflated"]
    assert f["rubber_stamp"] == ["inflated"]  # the shorter, measured time counts
    assert "no-claim" not in f["review_time_missing"]
    assert r["reviews_timed_by_ledger"] == 3 and r["median_ledger_review_ms"] == 240_000


def test_a_claim_within_a_minute_of_the_ledger_is_fine():
    _, f = report_of(case("close", 0, 200, 250_000))
    assert f["review_time_unsupported"] == [] and f["rubber_stamp"] == []


def test_far_off_occurred_at_is_not_live():
    # occurred_at three hours before receipt: the ledger's receipt times say nothing about the review
    _, f = report_of(case("late", 0, 5, 600_000, live=False))
    assert f["review_time_unsupported"] == []


# ---------------------------------------------------------------- a running ledger
@pytest.fixture
def ledger(tmp_path):
    settings = Settings(
        database_url=db_url(tmp_path),
        keys_dir=str(tmp_path / "keys"),
        checkpoint_interval_seconds=0,
        self_check_interval_seconds=0,
        rate_limit_per_minute=100_000,
    )
    app = create_app(settings)
    S = sessionmaker(make_engine(settings.database_url), expire_on_commit=False)
    with S() as s:
        org = service.create_org(s, "acme", "Acme")
        key = service.create_api_key(s, org, ALL)
        service.create_stream(s, org, "pa", "us.prior_auth.v2")
        s.commit()
    c = TestClient(app, headers={"Authorization": f"Bearer {key}"})
    return {"app": app, "c": c, "S": S, "key": key, "settings": settings, "tmp": tmp_path}


def add(led, n, start=0):
    for i in range(start, start + n):
        assert led["c"].post("/v1/streams/pa/events", json=ai(f"case-{i}")).status_code == 201


def test_live_events_through_the_api_get_timed(ledger):
    c = ledger["c"]
    c.post("/v1/streams/pa/events", json=ai("x"))
    c.post(
        "/v1/streams/pa/events",
        json={
            "type": "review.evidence_viewed",
            "subject": "x",
            "actor": DOC,
            "evidence": {"notes": "b" * 64},
        },
    )
    for ev in (
        {
            "type": "decision.reviewed",
            "subject": "x",
            "outcome": "deny",
            "duration_ms": 480_000,
            "actor": DOC,
        },
        {"type": "decision.finalized", "subject": "x", "outcome": "deny", "actor": DOC},
    ):
        assert c.post("/v1/streams/pa/events", json=ev).status_code == 201
    rep = c.get("/v1/streams/pa/report").json()["body"]["report"]
    hits = {f["rule"]: f["subjects"] for f in rep["findings"]}
    assert hits["review_time_unsupported"] == ["x"] and rep["reviews_timed_by_ledger"] == 1


# ---------------------------------------------------------------- append-only guard
def test_database_refuses_changes_to_sealed_history(ledger):
    add(ledger, 3)
    ledger["c"].post("/v1/streams/pa/checkpoints")
    S = ledger["S"]
    assert guard.is_installed(S.kw["bind"]) is True
    for stmt in (
        update(Record).values(subject="forged"),
        delete(Record).where(Record.seq == 3),
        update(Checkpoint).values(root_hash="0" * 64),
        delete(Checkpoint),
    ):
        with S() as s, pytest.raises(DBAPIError, match="append-only"):
            s.execute(stmt)
            s.commit()
    with S() as s:  # inserting a cosignature is fine; changing one is not
        cp = s.query(Checkpoint).one()
        s.add(
            Cosignature(
                checkpoint_id=cp.id,
                witness_key_id="k" * 16,
                witness_url="w",
                body_json="{}",
                signature="s",
                received_at=datetime(2026, 1, 1),
            )
        )
        s.commit()
    with S() as s, pytest.raises(DBAPIError, match="append-only"):
        s.execute(update(Cosignature).values(signature="t"))
        s.commit()
    with S() as s:  # the witness label on a checkpoint may change
        s.execute(update(Checkpoint).values(witness_status="cosigned 1/1"))
        s.commit()
    with S() as s:  # the owner can drop the guard (that is what the hash chain is for)
        guard.remove(s.connection())
        s.execute(update(Record).where(Record.seq == 1).values(subject="forged"))
        s.commit()
    assert guard.is_installed(S.kw["bind"]) is False
    with S() as s:
        guard.install(s.connection())
        s.commit()
    assert guard.is_installed(S.kw["bind"]) is True


def test_migration_installs_the_guard(tmp_path):
    engine = make_engine(db_url(tmp_path, "fresh"))
    ensure_schema(engine, LEDGER)
    assert guard.is_installed(engine) is True


def test_app_grants_never_allow_rewriting_records():
    sql = guard.app_grants_sql("verdictlog_app")
    assert (
        "GRANT SELECT, INSERT ON records, merkle_nodes, checkpoints, cosignatures, timestamps TO verdictlog_app;"
        in sql
    )
    assert "GRANT UPDATE (witness_status) ON checkpoints TO verdictlog_app;" in sql
    lines = [ln for ln in sql.splitlines() if not ln.startswith("--")]
    for table in ("records", "merkle_nodes", "timestamps"):
        assert not any(table in ln and ("UPDATE" in ln or "DELETE" in ln) for ln in lines)
    with pytest.raises(ValueError):
        guard.app_grants_sql("x; DROP TABLE records")


# ---------------------------------------------------------------- self-check alarm
class Hook:
    def __init__(self):
        self.calls = []

    def __call__(self, request):
        self.calls.append(
            (json.loads(request.content), request.headers.get("x-verdictlog-signature"), request.content)
        )
        return httpx.Response(204)


def check(led):
    return {x["stream"]: x for x in led["c"].post("/v1/integrity/check").json()["streams"]}


def test_self_check_raises_and_clears_an_alarm(ledger):
    add(ledger, 5)
    ledger["c"].post("/v1/streams/pa/checkpoints")
    hook = Hook()
    sc = ledger["app"].state.self_checker
    sc.webhook_url, sc.webhook_secret, sc.http = (
        "https://alerts.example",
        "s3cret",
        httpx.Client(transport=httpx.MockTransport(hook)),
    )
    assert ledger["c"].get("/healthz").json()["integrity"] == "unchecked"
    assert check(ledger)["pa"]["status"] == "ok"
    assert ledger["c"].get("/healthz").json()["integrity"] == "ok" and hook.calls == []

    S = ledger["S"]
    with S() as s:
        guard.remove(s.connection())
        row = s.query(Record).filter(Record.seq == 3).one()
        original = row.entry_json
        row.entry_json = original.replace('"deny"', '"approve"')
        s.commit()
    res = check(ledger)["pa"]
    assert res["status"] == "failed" and "record 3" in res["error"]
    assert ledger["c"].get("/healthz").json()["integrity"] == "failed"
    payload, sig, body = hook.calls[-1]
    assert payload["event"] == "integrity.failed" and payload["stream"] == "pa"
    assert sig == "sha256=" + hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
    check(ledger)
    assert len(hook.calls) == 1  # no repeat while it stays failed

    with S() as s:
        s.query(Record).filter(Record.seq == 3).one().entry_json = original
        s.commit()
    assert check(ledger)["pa"]["status"] == "ok"
    assert hook.calls[-1][0]["event"] == "integrity.restored"
    assert ledger["c"].get("/v1/integrity").json()["append_only_guard"] is False


def rewrite_and_resign(S, keys_dir, drop_subject=None, edit=None):
    """What insider_rewrite.py does, through SQLAlchemy: rebuild the stream's records and checkpoint,
    re-signed with the ledger's own key, so every signature and the checkpoint check again."""
    keys = KeyRing(keys_dir)
    with S() as s:
        guard.remove(s.connection())
        st = s.query(Stream).filter(Stream.name == "pa").one()
        old = s.query(Record).filter(Record.stream_id == st.id).order_by(Record.seq).all()
        entries = [json.loads(r.entry_json) for r in old]
        kept = [(r, e) for r, e in zip(old, entries, strict=False) if e["event"]["subject"] != drop_subject]
        rows, prev, leaves = [], "0" * 64, []
        for n, (r, e) in enumerate(kept, start=1):
            ev = edit(e["event"]) if edit else e["event"]
            entry = dict(e, seq=n, prev_hash=prev, key_id=keys.active.key_id, event=ev)
            data = canonical_bytes(entry)
            h = hashlib.sha256(data).hexdigest()
            kid, sig = keys.sign(bytes.fromhex(h))
            leaves.append(merkle.leaf_hash(data))
            rows.append(
                Record(
                    stream_id=st.id,
                    seq=n,
                    subject=ev["subject"],
                    event_type=ev["type"],
                    received_at=r.received_at,
                    idempotency_key=r.idempotency_key,
                    request_digest=r.request_digest,
                    entry_json=data.decode(),
                    entry_hash=h,
                    leaf_hash=leaves[-1].hex(),
                    key_id=kid,
                    signature=sig,
                )
            )
            prev = h
        cp_ids = [c.id for c in s.query(Checkpoint).filter(Checkpoint.stream_id == st.id)]
        s.execute(delete(Cosignature).where(Cosignature.checkpoint_id.in_(cp_ids)))
        s.execute(delete(Checkpoint).where(Checkpoint.stream_id == st.id))
        s.execute(delete(Record).where(Record.stream_id == st.id))
        s.flush()
        s.add_all(rows)
        st.head_seq, st.head_hash = len(rows), prev
        s.flush()
        service.rebuild_merkle_nodes(s, st)  # the smart insider rebuilds the derived tree too
        org = s.get(service.Org, st.org_id)
        service.create_checkpoint(s, keys, org, st, "localhost")
        guard.install(s.connection())
        s.commit()
        return [r.entry_json for r in rows]


def test_self_check_remembers_and_catches_a_resigned_rewrite(ledger):
    add(ledger, 6)
    ledger["c"].post("/v1/streams/pa/checkpoints")
    assert check(ledger)["pa"]["status"] == "ok"
    rewrite_and_resign(
        ledger["S"],
        ledger["settings"].keys_dir,
        edit=lambda ev: dict(ev, outcome="approve") if ev["subject"] == "case-2" else ev,
    )
    with ledger["S"]() as s:  # every signature checks: the key did the signing
        st = s.query(Stream).filter(Stream.name == "pa").one()
        assert verify_stream_records(
            s.query(Record).filter(Record.stream_id == st.id).order_by(Record.seq).all(),
            KeyRing(ledger["settings"].keys_dir),
        )[0]
    res = check(ledger)["pa"]
    assert res["status"] == "failed" and "rewritten and re-signed" in res["error"]


def test_self_check_catches_a_log_that_shrank(ledger):
    add(ledger, 6)
    assert check(ledger)["pa"]["status"] == "ok"
    rewrite_and_resign(ledger["S"], ledger["settings"].keys_dir, drop_subject="case-4")
    res = check(ledger)["pa"]
    assert res["status"] == "failed" and "shrank from 6 to 5" in res["error"]


def test_self_check_catches_a_head_that_does_not_match(ledger):
    add(ledger, 4)
    with ledger["S"]() as s:  # the last record deleted, but nothing else fixed up
        guard.remove(s.connection())
        s.execute(delete(Record).where(Record.seq == 4))
        s.commit()
    assert "stream's head says 4 records" in check(ledger)["pa"]["error"]


# ---------------------------------------------------------------- receipts
def client_for(led, receipts):
    vl = Verdictlog(api_key=led["key"], base_url="http://testserver", retries=0, receipts=receipts)
    vl._http = TestClient(led["app"], headers={"Authorization": f"Bearer {led['key']}"})
    return vl


def test_receipts_prove_the_log_still_holds_what_the_ledger_signed(ledger, monkeypatch, capsys):
    path = ledger["tmp"] / "receipts.jsonl"
    vl = client_for(ledger, path)
    for i in range(3):
        vl.log("pa", ai(f"r-{i}"))
    vl.log_batch("pa", [ai("r-3"), ai("r-4")])
    receipts = [json.loads(line)["record"] for line in path.read_text(encoding="utf-8").splitlines()]
    assert len(receipts) == 5
    keys = vl.public_keys()
    assert V.compare_receipts(receipts, {("acme", "pa"): vl.records("pa")}, keys) == []

    monkeypatch.setattr(httpx, "Client", lambda **kw: TestClient(ledger["app"]))
    args = ["--base", "http://testserver", "--api-key", ledger["key"], "--receipts", str(path)]
    assert V.main_receipts(args) == 0
    assert "all 5 receipts match" in capsys.readouterr().out

    # The insider rewrites history and re-signs it with the ledger's own key: the receipts don't match.
    rewrite_and_resign(
        ledger["S"],
        ledger["settings"].keys_dir,
        edit=lambda ev: dict(ev, outcome="approve") if ev["subject"] == "r-1" else ev,
    )
    assert V.main_receipts(args) == 1
    out = capsys.readouterr().out
    assert (
        "different record at that position" in out and "4 of 5 receipts" in out
    )  # record 2 and every later link
    problems = V.compare_receipts(receipts, {("acme", "pa"): vl.records("pa")[:3]}, keys)
    assert any("records removed" in p for p in problems)


def test_forged_or_unknown_receipts_are_rejected(ledger):
    vl = client_for(ledger, None)
    rec = vl.log("pa", ai("f"))
    keys = vl.public_keys()
    assert V.check_receipt(rec, keys) is None
    forged = json.loads(json.dumps(rec))
    forged["entry"]["event"]["outcome"] = "approve"
    assert "does not match its hash" in V.check_receipt(forged, keys)
    assert "not among the ledger keys" in V.check_receipt(rec, {})


# ---------------------------------------------------------------- checkpoints soon after writes
def test_new_records_are_checkpointed_within_seconds(tmp_path):
    settings = Settings(
        database_url=db_url(tmp_path),
        keys_dir=str(tmp_path / "keys"),
        checkpoint_interval_seconds=3600,
        checkpoint_delay_seconds=0.05,
        self_check_interval_seconds=0,
        rate_limit_per_minute=100_000,
    )
    app = create_app(settings)
    S = sessionmaker(make_engine(settings.database_url), expire_on_commit=False)
    with S() as s:
        org = service.create_org(s, "acme", "Acme")
        key = service.create_api_key(s, org, ALL)
        service.create_stream(s, org, "pa", "generic.v1")
        s.commit()
    with TestClient(app, headers={"Authorization": f"Bearer {key}"}) as c:  # runs the background loops
        for size in (1, 3):
            for _ in range(size - (1 if size == 3 else 0)):
                assert c.post("/v1/streams/pa/events", json=ai(f"c{size}{_}")).status_code == 201
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                r = c.get("/v1/streams/pa/checkpoints/latest")
                if r.status_code == 200 and r.json()["body"]["tree_size"] == size:
                    break
                time.sleep(0.05)
            else:
                pytest.fail(f"no checkpoint at size {size} within 10 s of the write (hourly interval)")


# ---------------------------------------------------------------- the insider demos
@pytest.mark.skipif(bool(PG), reason="the demo is SQLite")
@pytest.mark.parametrize("mode", ["erase", "edit"])
def test_insider_rewrite_demo_fools_signatures_but_not_memory_and_undoes_cleanly(tmp_path, mode):
    from verdictlog.cli import main as cli

    demo = tmp_path / "demo"
    assert cli(["demo", "--no-serve", "--dir", str(demo)]) == 0
    engine = make_engine(f"sqlite:///{demo.as_posix()}/demo.db")
    S = sessionmaker(engine, expire_on_commit=False)
    keys = KeyRing(demo / "keys")

    def snapshot():
        with S() as s:
            st = s.query(Stream).filter(Stream.name == "ca-imr-cases").one()
            rows = s.query(Record).filter(Record.stream_id == st.id).order_by(Record.seq).all()
            return [r.entry_json for r in rows], verify_stream_records(rows, keys)[0]

    before, ok = snapshot()
    assert ok
    script = Path(__file__).resolve().parent.parent / "examples" / "insider_rewrite.py"
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parent.parent))
    run = lambda *extra: subprocess.run(
        [sys.executable, str(script), "--dir", str(demo), *extra],
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
    )
    out = run("--mode", mode)
    assert out.returncode == 0, out.stderr
    assert "refused the first attempt" in out.stdout
    after, ok = snapshot()
    assert ok, "the rewrite should re-sign everything so the ledger's own signatures still check"
    assert after != before and (len(after) < len(before) if mode == "erase" else len(after) == len(before))
    assert guard.is_installed(engine) is True  # tracks covered
    if mode == "edit":  # the doctor's own signature can't be re-made
        recs = [{"entry": json.loads(e)} for e in after]
        assert not V.check_review_signatures(recs)[0]
    out = run("--undo")
    assert out.returncode == 0, out.stderr
    assert snapshot() == (before, True) and guard.is_installed(engine) is True
