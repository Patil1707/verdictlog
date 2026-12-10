from _db import db_url  # noqa: E402
import sys
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from proofledger import verifier as V  # noqa: E402

from proofledger import service  # noqa: E402
from proofledger.api import create_app  # noqa: E402
from proofledger.config import Settings  # noqa: E402
from proofledger.db import make_engine  # noqa: E402
from proofledger.keys import KeyRing  # noqa: E402
from proofledger.models import Base, Cosignature  # noqa: E402
from proofledger.witness import create_witness_app  # noqa: E402

WURL = "https://witness.example"


class Switchable:
    """A witness client that can be taken offline."""

    def __init__(self, client):
        self.client, self.up = client, True

    def post(self, *a, **kw):
        if not self.up:
            raise httpx.ConnectError("witness offline")
        return self.client.post(*a, **kw)


def ev(i):
    return {"type": "decision.proposed", "subject": f"case-{i}", "outcome": "deny",
            "actor": {"type": "ai", "id": "agent", "model": "m", "model_version": "1"}}


def make_ledger(tmp_path, name, keys_dir, witness):
    settings = Settings(database_url=db_url(tmp_path, name.replace('-', '_')), keys_dir=str(keys_dir),
                        checkpoint_interval_seconds=0, log_origin="ledger.test", rate_limit_per_minute=100_000)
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
    wapp = create_witness_app(db_url(tmp_path, 'w'), str(tmp_path / "wkeys"), [log_pub])
    wc = TestClient(wapp)
    sw = Switchable(wc)
    app, c, h, S = make_ledger(tmp_path, "ledger", log_keys, sw)
    wkeys = {k["key_id"]: k["public_key"] for k in wc.get("/v1/keys").json()["keys"]}
    lkeys = {k["key_id"]: k["public_key"] for k in c.get("/v1/keys").json()["keys"]}
    return dict(tmp=tmp_path, log_keys=log_keys, wc=wc, sw=sw, app=app, c=c, h=h, S=S, wkeys=wkeys, lkeys=lkeys)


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
    _, c2, h2, _ = make_ledger(w["tmp"], "forked", w["log_keys"], w["sw"])
    for i in range(100, 108):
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
    strip = lambda cp: {k: cp[k] for k in ("body", "key_id", "signature")}  # noqa: E731
    r = w["wc"].post("/v1/add-checkpoint", json={"checkpoint": strip(small), "old_size": 6, "consistency_proof": []})
    assert r.status_code == 409 and "rollback" in r.text
    stranger = KeyRing(tmp_path / "stranger")
    body = dict(small["body"], key_id=stranger.active.key_id)
    import hashlib
    from proofledger.canonical import canonical_bytes
    kid, sig = stranger.sign(hashlib.sha256(canonical_bytes(body)).digest())
    r = w["wc"].post("/v1/add-checkpoint", json={"checkpoint": {"body": body, "key_id": kid, "signature": sig},
                                                 "old_size": 0, "consistency_proof": []})
    assert r.status_code == 403
