"""Per-customer signing keys: an org's records signed by its own key, which the log operator can't use."""

import json
import shutil

import httpx
import pytest
from _db import db_url
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker
from test_kms import FakeKms

from verdictlog import cli, kms, service
from verdictlog import verifier as V
from verdictlog.api import create_app
from verdictlog.config import Settings
from verdictlog.db import make_engine
from verdictlog.keys import KeyStore
from verdictlog.models import Base, Org, Record, Stream
from verdictlog.selfcheck import verify_stream_records

BASE = "http://ledger.test"


def ev(i):
    return {"type": "action.executed", "subject": f"c-{i}", "actor": {"type": "system", "id": "x"}}


class World:
    def __init__(self, tmp_path, **kw):
        self.tmp = tmp_path
        self.url = db_url(tmp_path)
        self.keys_dir = tmp_path / "keys"
        self.kw = kw
        self.start()
        S = sessionmaker(make_engine(self.url), expire_on_commit=False)
        Base.metadata.create_all(S.kw["bind"])
        self.S = S
        self.tokens = {}
        with S() as s:
            for slug in ("acme", "beta"):
                org = service.create_org(s, slug, slug.title())
                self.tokens[slug] = service.create_api_key(
                    s, org, ["events:write", "records:read", "checkpoints:write"]
                )
                service.create_stream(s, org, "pa", "generic.v1")
            s.commit()

    def start(self):
        self.settings = Settings(
            database_url=self.url,
            keys_dir=str(self.keys_dir),
            checkpoint_interval_seconds=0,
            self_check_interval_seconds=0,
            rate_limit_per_minute=100_000,
            **self.kw,
        )
        self.app = create_app(self.settings)
        self.c = TestClient(self.app)

    def h(self, org):
        return {"Authorization": f"Bearer {self.tokens[org]}"}

    def add(self, org, n, start=0):
        for i in range(start, start + n):
            assert self.c.post("/v1/streams/pa/events", json=ev(i), headers=self.h(org)).status_code == 201

    def records(self, org):
        return self.c.get("/v1/streams/pa/records", headers=self.h(org)).json()["records"]

    def verify(self, monkeypatch, org, *extra):
        monkeypatch.setattr(httpx, "Client", lambda **kw: ToLedger(self.c))
        return V.main(["--base", BASE, "--stream", "pa", "--api-key", self.tokens[org], *extra])


class ToLedger:
    def __init__(self, c):
        self.c = c

    def get(self, url, **kw):
        return self.c.get(url[len(BASE) :] if url.startswith(BASE) else url, **kw)


@pytest.fixture
def world(tmp_path):
    KeyStore(tmp_path / "keys").create_org_ring("acme")
    return World(tmp_path)


def pin(world, org, tmp_path):
    ring = world.app.state.key_store.org_ring(org)
    p = tmp_path / f"{org}-keys.json"
    p.write_text(json.dumps({k["key_id"]: k["public_key"] for k in ring.public_keys()}))
    return p


def test_an_org_with_its_own_key_has_its_records_signed_by_it(world):
    store = world.app.state.key_store
    world.add("acme", 3)
    world.add("beta", 2)
    acme_key = store.org_ring("acme").active.key_id
    assert {r["key_id"] for r in world.records("acme")} == {acme_key}
    assert {r["key_id"] for r in world.records("beta")} == {store.log.active.key_id}
    cp = world.c.post("/v1/streams/pa/checkpoints", headers=world.h("acme")).json()
    assert cp["key_id"] == store.log.active.key_id  # tree heads stay the log's statements


def test_org_keys_are_only_shown_to_that_org(world):
    store = world.app.state.key_store
    acme_key = store.org_ring("acme").active.key_id
    public = world.c.get("/v1/keys").json()
    assert acme_key not in {k["key_id"] for k in public["keys"]} and "org_rotations" not in public
    mine = world.c.get("/v1/keys", headers=world.h("acme")).json()
    assert {"key_id": acme_key, "org": "acme"}.items() <= next(
        k for k in mine["keys"] if k.get("org")
    ).items()
    other = world.c.get("/v1/keys", headers=world.h("beta")).json()
    assert acme_key not in {k["key_id"] for k in other["keys"]}
    assert world.c.get("/v1/keys", headers={"Authorization": "Bearer vl_nope"}).status_code == 401


def test_the_verifier_checks_records_against_the_pinned_org_key(world, tmp_path, monkeypatch, capsys):
    world.add("acme", 4)
    world.c.post("/v1/streams/pa/checkpoints", headers=world.h("acme"))
    assert world.verify(monkeypatch, "acme", "--org-keys", str(pin(world, "acme", tmp_path))) == 0
    out = capsys.readouterr().out
    assert "records 1-4 are signed with the org's own keys" in out
    wrong = tmp_path / "wrong.json"
    wrong.write_text(json.dumps({k["key_id"]: k["public_key"] for k in world.app.state.keys.public_keys()}))
    assert world.verify(monkeypatch, "acme", "--org-keys", str(wrong)) == 1


def test_the_operator_cannot_add_to_an_orgs_history_with_the_log_key(world, tmp_path, monkeypatch, capsys):
    world.add("acme", 3)
    pins = pin(world, "acme", tmp_path)
    # The operator takes the org's key off the server and signs a new record with the log's key.
    org_dir = world.keys_dir / "orgs" / "acme"
    shutil.move(org_dir, tmp_path / "acme-ring")
    world.start()
    world.add("acme", 1, start=3)
    assert world.verify(monkeypatch, "acme", "--org-keys", str(pins)) == 1
    assert "record 4 is signed with key" in capsys.readouterr().out
    # The server's own self-check, once it knows the org's key again, reports the same record.
    shutil.move(tmp_path / "acme-ring", org_dir)
    with world.S() as s:
        st = s.scalars(select(Stream).join(Org).where(Org.slug == "acme")).one()
        rows = list(s.scalars(select(Record).where(Record.stream_id == st.id).order_by(Record.seq)))
    ok, n, err = verify_stream_records(rows, KeyStore(world.keys_dir))
    assert not ok and n == 3 and "signed with the log's key" in err


def test_one_orgs_key_cannot_sign_another_orgs_records(world):
    store = world.app.state.key_store
    with world.S() as s:
        beta = s.scalars(select(Org).where(Org.slug == "beta")).one()
        service.append(s, store.org_ring("acme"), beta, "pa", [ev(0)])
        st = s.scalars(select(Stream).where(Stream.org_id == beta.id)).one()
        rows = list(s.scalars(select(Record).where(Record.stream_id == st.id)))
    ok, _, err = verify_stream_records(rows, store)
    assert not ok and "signed with org acme's key, but it belongs to beta" in err


def test_a_customer_can_hold_their_key_in_their_own_kms(tmp_path, monkeypatch):
    client = FakeKms()
    monkeypatch.setitem(kms._SCHEMES, "awskms", lambda uri: kms.AwsKmsSigner(uri, client=client))
    w = World(tmp_path, org_signing_keys=(("acme", ("awskms:///arn:aws:kms:eu-west-1:1:key/acme",)),))
    w.add("acme", 2)
    ring = w.app.state.key_store.org_ring("acme")
    assert ring.describe()[0]["source"].startswith("awskms://")
    assert {r["key_id"] for r in w.records("acme")} == {ring.active.key_id}
    assert {c[0] for c in client.calls} == {"arn:aws:kms:eu-west-1:1:key/acme"}
    assert not list((tmp_path / "keys" / "orgs" / "acme").glob("*.pem"))  # nothing private on the server


def test_the_same_key_for_two_orgs_is_refused(tmp_path, monkeypatch):
    client = FakeKms()
    monkeypatch.setitem(kms._SCHEMES, "awskms", lambda uri: kms.AwsKmsSigner(uri, client=client))
    with pytest.raises(ValueError, match="shared"):
        KeyStore(tmp_path / "k", org_external={"acme": ["awskms:///alias/x"], "beta": ["awskms:///alias/x"]})
    with pytest.raises(ValueError, match="not an org slug"):
        KeyStore(tmp_path / "k2", org_external={"../etc": ["awskms:///alias/y"]})


def test_admin_commands_create_rotate_and_export_org_keys(tmp_path, monkeypatch, capsys):
    url = db_url(tmp_path)
    monkeypatch.setenv("VL_DATABASE_URL", url)
    monkeypatch.setenv("VL_KEYS_DIR", str(tmp_path / "keys"))
    assert cli.main(["create-org", "acme", "Acme"]) == 0
    with pytest.raises(SystemExit, match="no org 'nope'"):
        cli.main(["create-org-key", "nope"])
    assert cli.main(["create-org-key", "acme"]) == 0
    assert cli.main(["rotate-signing-key", "--org", "acme"]) == 0
    capsys.readouterr()
    assert cli.main(["signing-keys"]) == 0
    listing = capsys.readouterr().out
    assert listing.count("org acme") == 2 and listing.count("log") == 1
    out = tmp_path / "acme.json"
    assert cli.main(["org-keys", "acme", "--out", str(out)]) == 0
    pins = json.loads(out.read_text())
    store = KeyStore(tmp_path / "keys")
    assert pins == {k["key_id"]: k["public_key"] for k in store.org_ring("acme").public_keys()}
    keys, problems = V.follow_rotations(dict([next(iter(pins.items()))]), store.org_ring("acme").rotations())
    assert problems == [] and set(keys) == set(pins)  # the org's rotation is signed by its previous key
