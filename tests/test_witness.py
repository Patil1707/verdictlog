import httpx
import pytest
from _db import db_url
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from verdictlog import (
    guard,
    service,
)
from verdictlog import verifier as V
from verdictlog.api import create_app
from verdictlog.config import Settings
from verdictlog.db import make_engine
from verdictlog.keys import KeyRing
from verdictlog.models import Base, Cosignature
from verdictlog.witness import create_witness_app

WURL = "https://witness.example"


class Switchable:
    """A witness client that can be taken offline."""

    def __init__(self, client):
        self.client, self.up = client, True

    def post(self, *a, **kw):
        if not self.up:
            raise httpx.ConnectError("witness offline")
        return self.client.post(*a, **kw)

    def get(self, *a, **kw):
        if not self.up:
            raise httpx.ConnectError("witness offline")
        return self.client.get(*a, **kw)


def ev(i):
    return {
        "type": "decision.proposed",
        "subject": f"case-{i}",
        "outcome": "deny",
        "actor": {"type": "ai", "id": "agent", "model": "m", "model_version": "1"},
    }


def make_ledger(tmp_path, name, keys_dir, witness):
    settings = Settings(
        database_url=db_url(tmp_path, name.replace("-", "_")),
        keys_dir=str(keys_dir),
        checkpoint_interval_seconds=0,
        log_origin="ledger.test",
        rate_limit_per_minute=100_000,
    )
    app = create_app(settings, witness_clients={WURL: witness})
    S = sessionmaker(make_engine(settings.database_url), expire_on_commit=False)
    Base.metadata.create_all(S.kw["bind"])
    with S() as s:
        org = service.create_org(s, "acme", "Acme")
        key = service.create_api_key(s, org, ["events:write", "records:read", "checkpoints:write"])
        service.create_stream(s, org, "pa", "generic.v1")
        s.commit()
    c = TestClient(app)
    h = {"Authorization": f"Bearer {key}"}
    return app, c, h, S


@pytest.fixture
def world(tmp_path):
    log_keys = tmp_path / "log_keys"
    log_pub = KeyRing(log_keys).active.public_hex
    wapp = create_witness_app(db_url(tmp_path, "w"), str(tmp_path / "wkeys"), [log_pub])
    wc = TestClient(wapp)
    sw = Switchable(wc)
    app, c, h, S = make_ledger(tmp_path, "ledger", log_keys, sw)
    wkeys = {k["key_id"]: k["public_key"] for k in wc.get("/v1/keys").json()["keys"]}
    lkeys = {k["key_id"]: k["public_key"] for k in c.get("/v1/keys").json()["keys"]}
    return {
        "tmp": tmp_path,
        "log_keys": log_keys,
        "wc": wc,
        "sw": sw,
        "app": app,
        "c": c,
        "h": h,
        "S": S,
        "wkeys": wkeys,
        "lkeys": lkeys,
    }


def add(w, start, end):
    for i in range(start, end):
        assert w["c"].post("/v1/streams/pa/events", json=ev(i), headers=w["h"]).status_code == 201


def test_checkpoints_get_cosigned_and_extend_consistently(world):
    w = world
    add(w, 0, 4)
    cp1 = w["c"].post("/v1/streams/pa/checkpoints", headers=w["h"]).json()
    assert cp1["witness_status"] == "cosigned 1/1" and V.count_cosignatures(cp1, w["wkeys"]) == 1
    add(w, 4, 11)
    cp2 = w["c"].post("/v1/streams/pa/checkpoints", headers=w["h"]).json()
    assert V.count_cosignatures(cp2, w["wkeys"]) == 1 and cp2["body"]["tree_size"] == 11
    assert V.count_cosignatures(cp2, {}) == 0  # unpinned witness keys count for nothing
    proof = w["c"].get("/v1/streams/pa/proofs/inclusion", params={"seq": 2}, headers=w["h"]).json()
    assert V.check_inclusion(proof, w["lkeys"]) and V.count_cosignatures(proof["checkpoint"], w["wkeys"]) == 1
    logs = w["wc"].get("/v1/logs").json()["logs"]
    assert logs[0]["origin"] == "ledger.test/acme/pa" and logs[0]["tree_size"] == 11


def test_offline_witness_is_retried_later(world):
    w = world
    add(w, 0, 3)
    w["sw"].up = False
    cp = w["c"].post("/v1/streams/pa/checkpoints", headers=w["h"]).json()
    assert cp["witness_status"] == "cosigned 0/1" and cp["cosignatures"] == []
    w["sw"].up = True
    w["app"].state.checkpoint_all()  # what the background loop runs
    latest = w["c"].get("/v1/streams/pa/checkpoints/latest", headers=w["h"]).json()
    assert latest["witness_status"] == "cosigned 1/1" and V.count_cosignatures(latest, w["wkeys"]) == 1


def test_ledger_resyncs_when_witness_knows_a_later_size(world):
    w = world
    add(w, 0, 5)
    w["c"].post("/v1/streams/pa/checkpoints", headers=w["h"])
    with w["S"]() as s:  # ledger forgets it was witnessed; it will send old_size=0
        guard.remove(s.connection())  # only possible for the database owner
        s.query(Cosignature).delete()
        s.commit()
    add(w, 5, 9)
    cp = w["c"].post("/v1/streams/pa/checkpoints", headers=w["h"]).json()
    assert V.count_cosignatures(cp, w["wkeys"]) == 1  # 409 -> retried with proof from size 5


def test_fork_is_refused_and_kept_as_evidence(world):
    w = world
    add(w, 0, 5)
    w["c"].post("/v1/streams/pa/checkpoints", headers=w["h"])
    # an operator with the same signing key secretly runs a second, different history
    # with the same size, so the two signed checkpoints prove the fork on their own
    _, c2, h2, _ = make_ledger(w["tmp"], "forked", w["log_keys"], w["sw"])
    for i in range(100, 105):
        c2.post("/v1/streams/pa/events", json=ev(i), headers=h2)
    forked = c2.post("/v1/streams/pa/checkpoints", headers=h2).json()
    assert forked["witness_status"] == "cosigned 0/1" and V.count_cosignatures(forked, w["wkeys"]) == 0
    evidence = w["wc"].get("/v1/evidence").json()["evidence"]
    assert evidence and evidence[0]["kind"] == "fork"


def test_rollback_and_untrusted_key_are_refused(world, tmp_path):
    w = world
    add(w, 0, 3)
    small = w["c"].post("/v1/streams/pa/checkpoints", headers=w["h"]).json()
    add(w, 3, 6)
    w["c"].post("/v1/streams/pa/checkpoints", headers=w["h"])
    strip = lambda cp: {k: cp[k] for k in ("body", "key_id", "signature")}
    # anyone can replay an older checkpoint: refused, but it is not evidence against the log
    r = w["wc"].post(
        "/v1/add-checkpoint", json={"checkpoint": strip(small), "old_size": 6, "consistency_proof": []}
    )
    assert r.status_code == 409 and "stale" in r.text
    assert w["wc"].get("/v1/evidence").json()["evidence"] == []
    # the log itself signing a smaller tree after a larger one is a real rollback, and is kept as evidence
    import hashlib

    from verdictlog.canonical import canonical_bytes

    body = dict(small["body"], issued_at="2999-01-01T00:00:00.000000Z")
    kid, sig = KeyRing(w["log_keys"]).sign(hashlib.sha256(canonical_bytes(body)).digest())
    r = w["wc"].post(
        "/v1/add-checkpoint",
        json={
            "checkpoint": {"body": body, "key_id": kid, "signature": sig},
            "old_size": 6,
            "consistency_proof": [],
        },
    )
    assert r.status_code == 409 and "rollback" in r.text
    assert [e["kind"] for e in w["wc"].get("/v1/evidence").json()["evidence"]] == ["rollback"]
    stranger = KeyRing(tmp_path / "stranger")
    body = dict(small["body"], key_id=stranger.active.key_id)
    kid, sig = stranger.sign(hashlib.sha256(canonical_bytes(body)).digest())
    r = w["wc"].post(
        "/v1/add-checkpoint",
        json={
            "checkpoint": {"body": body, "key_id": kid, "signature": sig},
            "old_size": 0,
            "consistency_proof": [],
        },
    )
    assert r.status_code == 403


def test_bad_proof_from_anyone_is_refused_without_evidence(world):
    """A genuine newer checkpoint sent with a junk proof must not frame an honest log."""
    w = world
    add(w, 0, 3)
    w["c"].post("/v1/streams/pa/checkpoints", headers=w["h"])
    w["sw"].up = False  # keep the witness at size 3
    add(w, 3, 7)
    newer = w["c"].post("/v1/streams/pa/checkpoints", headers=w["h"]).json()
    w["sw"].up = True
    strip = {k: newer[k] for k in ("body", "key_id", "signature")}
    r = w["wc"].post(
        "/v1/add-checkpoint", json={"checkpoint": strip, "old_size": 3, "consistency_proof": ["00" * 32]}
    )
    assert r.status_code == 409
    assert w["wc"].get("/v1/evidence").json()["evidence"] == []
    w["app"].state.checkpoint_all()  # the ledger's own, valid proof is still accepted
    latest = w["c"].get("/v1/streams/pa/checkpoints/latest", headers=w["h"]).json()
    assert V.count_cosignatures(latest, w["wkeys"]) == 1


def test_ledger_stores_only_valid_cosignatures(tmp_path):
    """A broken or hostile witness can't make a checkpoint look cosigned, or stop the checkpointer."""

    class Liar:
        def __init__(self, reply):
            self.reply = reply

        def post(self, *a, **kw):
            return httpx.Response(200, json=self.reply)

        def get(self, *a, **kw):
            return httpx.Response(200, json={"keys": []})

    for reply in ({"body": {"kind": "cosignature"}, "key_id": "zz", "signature": "nope"}, {}):
        _app, c, h, _ = make_ledger(tmp_path / str(len(reply)), "liar", tmp_path / "lk", Liar(reply))
        c.post("/v1/streams/pa/events", json=ev(1), headers=h)
        r = c.post("/v1/streams/pa/checkpoints", headers=h)
        assert r.status_code == 201
        assert r.json()["witness_status"] == "cosigned 0/1" and r.json()["cosignatures"] == []


def test_contradictions_are_kept_as_evidence_whatever_old_size_is_claimed(tmp_path):
    """A rewritten log offers a re-signed checkpoint that doesn't extend what the witness cosigned. Whatever
    old_size comes with it, the witness keeps both log-signed checkpoints as proof (rollback or fork)."""
    import hashlib as _h

    from verdictlog.canonical import canonical_bytes

    log_keys = KeyRing(tmp_path / "lk")
    wc = TestClient(
        create_witness_app(db_url(tmp_path, "wev"), str(tmp_path / "wk"), [log_keys.active.public_hex])
    )

    def cp(size, root, issued):
        body = {
            "v": 1,
            "kind": "checkpoint",
            "log_origin": "l",
            "org": "o",
            "stream": "s",
            "tree_size": size,
            "root_hash": root,
            "chain_head": "c" * 64,
            "issued_at": issued,
            "key_id": log_keys.active.key_id,
        }
        kid, sig = log_keys.sign(_h.sha256(canonical_bytes(body)).digest())
        return {"body": body, "key_id": kid, "signature": sig}

    first = cp(5, "a" * 64, "2026-12-11T10:00:00.000000Z")
    assert wc.post("/v1/add-checkpoint", json={"checkpoint": first, "old_size": 0}).status_code == 200
    shrunk = cp(3, "b" * 64, "2026-12-11T11:00:00.000000Z")  # smaller tree, signed later
    r = wc.post("/v1/add-checkpoint", json={"checkpoint": shrunk, "old_size": 0})
    assert r.status_code == 409 and "rollback" in r.json()["detail"]
    forked = cp(5, "c" * 64, "2026-12-11T12:00:00.000000Z")  # same size, different history
    r = wc.post("/v1/add-checkpoint", json={"checkpoint": forked, "old_size": 0})
    assert r.status_code == 409 and "fork" in r.json()["detail"]
    kinds = sorted(e["kind"] for e in wc.get("/v1/evidence").json()["evidence"])
    assert kinds == ["fork", "rollback"]
    older = cp(3, "d" * 64, "2026-12-11T09:00:00.000000Z")  # just an old checkpoint: refused, not evidence
    assert wc.post("/v1/add-checkpoint", json={"checkpoint": older, "old_size": 5}).status_code == 409
    assert len(wc.get("/v1/evidence").json()["evidence"]) == 2


def test_a_witness_reads_the_logs_it_trusts_from_a_file(tmp_path):
    from verdictlog.cli import _read_trust_file

    good = tmp_path / "trusted.txt"
    good.write_text("# logs we watch\n\n" + "AB" * 32 + "   # acme, added 2026-12-19\n" + "cd" * 32 + "\n")
    assert _read_trust_file(str(good)) == ["ab" * 32, "cd" * 32]
    bad = tmp_path / "bad.txt"
    bad.write_text("ab" * 32 + "\nnot-a-key\n")
    with pytest.raises(SystemExit, match=r"bad\.txt:2: not an Ed25519 public key"):
        _read_trust_file(str(bad))
