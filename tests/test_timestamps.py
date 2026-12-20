"""RFC 3161 certified timestamps on checkpoints, against a real (local, OpenSSL) timestamp authority."""

import base64
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from _db import db_url
from _tsa import LocalTSA, needs_openssl_ts, unsort_certificates
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.orm import sessionmaker

from verdictlog import service, timestamps
from verdictlog import verifier as V
from verdictlog.api import create_app
from verdictlog.config import Settings
from verdictlog.db import make_engine
from verdictlog.models import Base

pytest.importorskip("rfc3161_client")
pytestmark = needs_openssl_ts

TSA_URL = "https://tsa.test/tsr"
BASE = "http://ledger.test"


@pytest.fixture
def tsa(tmp_path):
    return LocalTSA(tmp_path / "tsa")


def test_a_timestamp_is_checked_against_the_checkpoint_the_nonce_and_the_tsa_chain(tsa):
    msg = b'{"kind":"checkpoint","tree_size":3}'
    stamp = timestamps.fetch(tsa, TSA_URL, msg, timestamps.load_roots(tsa.roots))
    assert abs(stamp.gen_time - datetime.now(timezone.utc)) < timedelta(minutes=1)
    reply = base64.b64decode(stamp.token)
    assert timestamps.check(reply, msg) == stamp.gen_time  # without roots: hash and status only
    with pytest.raises(timestamps.TimestampError, match="different checkpoint"):
        timestamps.check(reply, msg + b" ")
    other = LocalTSA(tsa.dir.parent / "other")
    with pytest.raises(timestamps.TimestampError, match="certificate chain"):
        timestamps.check(reply, msg, certs=timestamps.load_roots(other.roots))


@pytest.mark.parametrize("mode, why", [("wrong-hash", "different checkpoint"), ("down", "503")])
def test_bad_tsa_replies_are_refused(tsa, mode, why):
    tsa.mode = mode
    with pytest.raises(timestamps.TimestampError, match=why):
        timestamps.fetch(tsa, TSA_URL, b"checkpoint")


def test_a_replayed_reply_is_refused(tsa):
    timestamps.fetch(tsa, TSA_URL, b"checkpoint")
    tsa.mode = "replay"
    with pytest.raises(timestamps.TimestampError, match="nonce"):
        timestamps.fetch(tsa, TSA_URL, b"checkpoint")


def test_tokens_with_an_unsorted_certificate_set_are_accepted_unchanged(tsa):
    """DigiCert and Sectigo send the SET out of DER order; strict parsers refuse it, but it isn't signed."""
    tsa.mode = "unsorted"
    msg = b"checkpoint"
    stamp = timestamps.fetch(tsa, TSA_URL, msg, timestamps.load_roots(tsa.roots))
    raw = base64.b64decode(stamp.token)
    assert raw == tsa.last  # stored exactly as sent
    assert timestamps.sort_certificate_set(raw) != raw
    assert timestamps.sort_certificate_set(timestamps.sort_certificate_set(raw)) == (
        timestamps.sort_certificate_set(raw)
    )
    assert unsort_certificates(timestamps.sort_certificate_set(raw)) == raw


def ledger(tmp_path, tsa, **kw):
    settings = Settings(
        database_url=db_url(tmp_path),
        keys_dir=str(tmp_path / "keys"),
        checkpoint_interval_seconds=0,
        self_check_interval_seconds=0,
        rate_limit_per_minute=100_000,
        timestamp_urls=(TSA_URL,),
        **kw,
    )
    app = create_app(settings, tsa_client=tsa)
    S = sessionmaker(make_engine(settings.database_url), expire_on_commit=False)
    Base.metadata.create_all(S.kw["bind"])
    with S() as s:
        org = service.create_org(s, "acme", "Acme")
        key = service.create_api_key(s, org, ["events:write", "records:read", "checkpoints:write"])
        service.create_stream(s, org, "pa", "generic.v1")
        s.commit()
    c = TestClient(app)
    h = {"Authorization": f"Bearer {key}"}
    for i in range(4):
        ev = {"type": "action.executed", "subject": f"c-{i}", "actor": {"type": "system", "id": "x"}}
        assert c.post("/v1/streams/pa/events", json=ev, headers=h).status_code == 201
    return app, c, h, S


class ToLedger:
    def __init__(self, c):
        self.c = c

    def get(self, url, **kw):
        return self.c.get(url[len(BASE) :] if url.startswith(BASE) else url, **kw)


def test_checkpoints_get_timestamped_and_the_verifier_checks_them(tmp_path, tsa, monkeypatch, capsys):
    _, c, h, _ = ledger(tmp_path, tsa, timestamp_roots=str(tsa.roots))
    cp = c.post("/v1/streams/pa/checkpoints", headers=h).json()
    (stamp,) = cp["timestamps"]
    assert stamp["tsa_url"] == TSA_URL and stamp["gen_time"].endswith("Z")
    assert c.get("/v1/streams/pa/checkpoints/latest", headers=h).json()["timestamps"] == [stamp]
    assert V.check_timestamps(cp, tsa.roots.read_bytes()) == [(TSA_URL, stamp["gen_time"], None)]

    monkeypatch.setattr(httpx, "Client", lambda **kw: ToLedger(c))
    args = ["--base", BASE, "--stream", "pa", "--api-key", h["Authorization"][7:]]
    assert V.main([*args, "--tsa-roots", str(tsa.roots), "--min-timestamps", "1"]) == 0
    assert "timestamped by https://tsa.test/tsr" in capsys.readouterr().out
    assert V.main(args) == 0
    assert "pass --tsa-roots to check them" in capsys.readouterr().out
    other = LocalTSA(tmp_path / "other")
    assert V.main([*args, "--tsa-roots", str(other.roots)]) == 1  # a TSA you don't trust counts for nothing
    assert "doesn't verify" in capsys.readouterr().out


def test_a_tsa_that_is_down_does_not_stop_checkpoints_and_is_retried(tmp_path, tsa, caplog):
    app, c, h, _S = ledger(tmp_path, tsa)
    tsa.mode = "down"
    cp = c.post("/v1/streams/pa/checkpoints", headers=h).json()
    assert cp["body"]["tree_size"] == 4 and "timestamps" not in cp
    assert "timestamp authority https://tsa.test/tsr failed" in caplog.text
    tsa.mode = "ok"
    app.state.checkpoint_all(background=False)
    assert len(c.get("/v1/streams/pa/checkpoints/latest", headers=h).json()["timestamps"]) == 1
    before = tsa.requests
    app.state.checkpoint_all(background=False)
    assert tsa.requests == before  # already timestamped: not asked again


def test_timestamps_are_append_only(tmp_path, tsa):
    _, c, h, S = ledger(tmp_path, tsa)
    c.post("/v1/streams/pa/checkpoints", headers=h)
    with S() as s:
        for sql in ("UPDATE timestamps SET token = 'x'", "DELETE FROM timestamps"):
            with pytest.raises(Exception, match="append-only"):
                s.execute(text(sql))
            s.rollback()
