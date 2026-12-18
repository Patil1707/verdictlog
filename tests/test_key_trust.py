"""Trusting keys properly: signed key changes, witness-confirmed keys, pin-keys, CORS and the standalone page."""

import base64
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

import httpx
import pytest
from _db import db_url
from fastapi.testclient import TestClient
from test_witness import WURL, add, make_ledger

from verdictlog import keys as K
from verdictlog import verifier as V
from verdictlog import verifypage
from verdictlog.api import create_app
from verdictlog.config import Settings
from verdictlog.keys import KeyRing, follow_rotations, key_id_for, rotation_digest
from verdictlog.witness import create_witness_app

LEDGER = "http://ledger.test"


class Router:
    """Stands in for httpx.Client: sends each URL to the ledger's or the witness's test app."""

    def __init__(self, ledger, witness):
        self.ledger, self.witness = ledger, witness

    def get(self, url, **kw):
        if url.startswith(WURL):
            return self.witness.get(url[len(WURL) :], **kw)
        return self.ledger.get(url[len(LEDGER) :] if url.startswith(LEDGER) else url, **kw)


@pytest.fixture
def world(tmp_path, monkeypatch):
    log_keys = tmp_path / "log_keys"
    log_pub = KeyRing(log_keys).active.public_hex
    wdb = db_url(tmp_path, "w")
    wapp = create_witness_app(wdb, str(tmp_path / "wkeys"), [log_pub])
    wc = TestClient(wapp)
    app, c, h, _S = make_ledger(tmp_path, "ledger", log_keys, wc)
    monkeypatch.setattr(httpx, "Client", lambda **kw: Router(c, wc))
    return {
        "tmp": tmp_path,
        "log_keys": log_keys,
        "wdb": wdb,
        "wapp": wapp,
        "wc": wc,
        "app": app,
        "c": c,
        "h": h,
        "key": h["Authorization"][7:],
    }


def verify(w, *extra):
    return V.main(["--base", LEDGER, "--stream", "pa", "--api-key", w["key"], *extra])


# ---------------------------------------------------------------- signed key changes
def test_each_key_change_is_signed_by_the_old_and_the_new_key(tmp_path):
    ring = KeyRing(tmp_path / "k")
    first = {ring.active.key_id: ring.active.public_hex}
    ring.rotate()
    ring.rotate()
    st = ring.rotations()
    assert len(st) == 2 and all(s["body"]["kind"] == "key_rotation" for s in st)
    for impl in (follow_rotations, V.follow_rotations):  # the server's code and the verifier's own copy agree
        keys, problems = impl(first, st)
        assert set(keys) == {k["key_id"] for k in ring.public_keys()} and problems == []
    # Without proof that the new key is held, or with any field changed, the change is not followed.
    broken = json.loads(json.dumps(st))
    broken[0]["new_key_signature"] = "00" * 64
    assert set(follow_rotations(first, broken)[0]) == set(first)
    edited = json.loads(json.dumps(st))
    edited[0]["body"]["issued_at"] = "2030-01-01T00:00:00Z"
    assert set(V.follow_rotations(first, edited)[0]) == set(first)


def test_a_key_that_signs_two_successors_is_treated_as_compromised(tmp_path):
    ring = KeyRing(tmp_path / "k")
    first = {ring.active.key_id: ring.active.public_hex}
    old = ring.active.private
    ring.rotate()
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    evil = Ed25519PrivateKey.generate()
    pub = evil.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    body = {
        "v": 1,
        "kind": "key_rotation",
        "algorithm": "Ed25519",
        "previous_key_id": next(iter(first)),
        "key_id": key_id_for(pub),
        "public_key": pub.hex(),
        "issued_at": "2026-12-11T00:00:00Z",
    }
    d = rotation_digest(body)
    forged = {"body": body, "signature": old.sign(d).hex(), "new_key_signature": evil.sign(d).hex()}
    for impl in (follow_rotations, V.follow_rotations):
        keys, problems = impl(first, [*ring.rotations(), forged])
        assert set(keys) == set(first) and problems and "more than one successor" in problems[0]


def test_older_key_rings_get_their_key_changes_signed(tmp_path):
    ring = KeyRing(tmp_path / "k")
    first = {ring.active.key_id: ring.active.public_hex}
    ring.rotate()
    (tmp_path / "k" / K.ROTATIONS_FILE).unlink()  # a ring from before signed key changes
    again = KeyRing(tmp_path / "k")
    assert set(follow_rotations(first, again.rotations())[0]) == {k["key_id"] for k in again.public_keys()}


# ---------------------------------------------------------------- witness learns keys only through signed changes
def test_witness_follows_the_ledgers_signed_key_change_and_remembers_it(world, tmp_path):
    w = world
    add(w, 0, 3)
    assert (
        w["c"].post("/v1/streams/pa/checkpoints", headers=w["h"]).json()["witness_status"] == "cosigned 1/1"
    )
    new = w["app"].state.keys.rotate()
    add(w, 3, 6)
    cp = w["c"].post("/v1/streams/pa/checkpoints", headers=w["h"]).json()
    assert cp["key_id"] == new and cp["witness_status"] == "cosigned 1/1"
    assert new in w["wc"].get("/v1/keys").json()["trusted_log_public_keys"]
    # A restarted witness still trusts it (kept in its database).
    again = create_witness_app(w["wdb"], str(tmp_path / "wkeys"), [])
    assert new in TestClient(again).get("/v1/keys").json()["trusted_log_public_keys"]
    # And the checker follows the change from the originally pinned key.
    pinned = tmp_path / "pinned.json"
    first = {k: v for k, v in V._valid_keys(w["c"].get("/v1/keys").json()).items() if k != new}
    pinned.write_text(json.dumps(first))
    assert verify(w, "--keys", str(pinned), "--witness", WURL, "--min-cosignatures", "1") == 0


def test_witness_refuses_a_key_nobody_vouched_for(world):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from verdictlog.canonical import canonical_bytes

    evil = Ed25519PrivateKey.generate()
    pub = evil.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    kid = key_id_for(pub)
    body = {
        "v": 1,
        "kind": "checkpoint",
        "key_id": kid,
        "log_origin": "ledger.test",
        "org": "acme",
        "stream": "pa",
        "tree_size": 1,
        "root_hash": "ab" * 32,
        "chain_head": "cd" * 32,
        "issued_at": "2026-12-11T00:00:00Z",
    }
    cp = {
        "body": body,
        "key_id": kid,
        "signature": evil.sign(hashlib.sha256(canonical_bytes(body)).digest()).hex(),
    }
    rot = {
        "v": 1,
        "kind": "key_rotation",
        "algorithm": "Ed25519",
        "previous_key_id": kid,
        "key_id": kid,
        "public_key": pub.hex(),
        "issued_at": "2026-12-11T00:00:00Z",
    }
    selfsigned = {
        "body": rot,
        "signature": evil.sign(rotation_digest(rot)).hex(),
        "new_key_signature": evil.sign(rotation_digest(rot)).hex(),
    }
    r = world["wc"].post(
        "/v1/add-checkpoint", json={"checkpoint": cp, "old_size": 0, "key_rotations": [selfsigned]}
    )
    assert r.status_code == 403 and kid not in world["wc"].get("/v1/keys").json()["trusted_log_public_keys"]


# ---------------------------------------------------------------- the checker: pinned, swapped, witness-confirmed
def test_checker_uses_witness_confirmed_keys_when_nothing_is_pinned(world, capsys):
    add(world, 0, 3)
    world["c"].post("/v1/streams/pa/checkpoints", headers=world["h"])
    assert verify(world, "--witness", WURL, "--min-cosignatures", "1") == 0
    out = capsys.readouterr().out
    assert "witness was set up to trust" in out and "ledger key(s) used are ones witness" in out
    assert "fetched from the server" not in out


def test_checker_refuses_a_swapped_pinned_key(world, tmp_path, capsys):
    add(world, 0, 2)
    kid = world["app"].state.keys.active.key_id
    (tmp_path / "pinned.json").write_text(json.dumps({kid: "11" * 32}))
    assert verify(world, "--keys", str(tmp_path / "pinned.json")) == 1
    assert "not the one you pinned" in capsys.readouterr().out


def test_checker_fails_when_the_witness_never_trusted_the_ledgers_key(tmp_path, monkeypatch, capsys):
    other = KeyRing(tmp_path / "unrelated").active.public_hex
    wc = TestClient(create_witness_app(db_url(tmp_path, "w"), str(tmp_path / "wkeys"), [other]))
    _app, c, h, _S = make_ledger(tmp_path, "ledger", tmp_path / "log_keys", wc)
    monkeypatch.setattr(httpx, "Client", lambda **kw: Router(c, wc))
    w = {"c": c, "h": h, "key": h["Authorization"][7:]}
    add(w, 0, 2)
    c.post("/v1/streams/pa/checkpoints", headers=h)  # the witness refuses it (403)
    pinned = tmp_path / "pinned.json"
    pinned.write_text(json.dumps(V._valid_keys(c.get("/v1/keys").json())))
    assert verify(w, "--keys", str(pinned), "--witness", WURL) == 1
    assert "not ones witness" in capsys.readouterr().out


def test_pin_keys_writes_then_follows_only_signed_changes(world, tmp_path, capsys):
    out = tmp_path / "ledger-keys.json"
    assert V.main_pin(["--base", LEDGER, "--out", str(out), "--witness", WURL]) == 0
    first = json.loads(out.read_text())
    assert "confirmed by 1 witness" in capsys.readouterr().out
    new = world["app"].state.keys.rotate()
    assert V.main_pin(["--base", LEDGER, "--out", str(out)]) == 0
    assert set(json.loads(out.read_text())) == set(first) | {new} and "added 1 key" in capsys.readouterr().out
    out.write_text(json.dumps(dict.fromkeys(first, "22" * 32)))  # a file that disagrees with the server
    assert V.main_pin(["--base", LEDGER, "--out", str(out)]) == 1


# ---------------------------------------------------------------- reading from a verify page elsewhere
def test_cors_is_off_by_default_and_read_only_when_on(tmp_path):
    plain = TestClient(
        create_app(Settings(database_url=db_url(tmp_path, "a"), keys_dir=str(tmp_path / "ka")))
    )
    assert "access-control-allow-origin" not in plain.get("/v1/keys", headers={"Origin": "null"}).headers
    open_ = TestClient(
        create_app(
            Settings(database_url=db_url(tmp_path, "b"), keys_dir=str(tmp_path / "kb"), cors_origins=("*",))
        )
    )
    pre = open_.options(
        "/v1/keys",
        headers={
            "Origin": "null",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "authorization",
        },
    )
    assert pre.status_code == 200 and "authorization" in pre.headers["access-control-allow-headers"].lower()
    post = open_.options("/v1/keys", headers={"Origin": "null", "Access-Control-Request-Method": "POST"})
    assert post.status_code == 400  # writes are never allowed cross-origin


def test_witness_data_is_readable_from_any_page(world):
    assert (
        world["wc"].get("/v1/keys", headers={"Origin": "null"}).headers["access-control-allow-origin"] == "*"
    )


# ---------------------------------------------------------------- the standalone page
def test_standalone_page_is_self_contained_and_pins_its_own_code():
    html = verifypage.build()
    assert not any(m in html for m in ("__CSP__", "__STYLE__", "__SCRIPT__", "__VERSION__"))
    assert "src=" not in html and "<link" not in html  # loads nothing
    script = html.split("<script>", 1)[1].rsplit("</script>", 1)[0]
    style = html.split("<style>", 1)[1].split("</style>", 1)[0]
    csp = re.search(r'Content-Security-Policy" content="([^"]+)"', html).group(1)
    h = lambda t: "'sha256-" + base64.b64encode(hashlib.sha256(t.encode()).digest()).decode() + "'"
    assert (
        f"script-src {h(script)};" in csp and f"style-src {h(style)};" in csp and "default-src 'none'" in csp
    )


@pytest.mark.skipif(not shutil.which("node"), reason="needs Node.js")
def test_browser_follows_the_same_signed_key_changes(tmp_path):
    ring = KeyRing(tmp_path / "k")
    first = {ring.active.key_id: ring.active.public_hex}
    ring.rotate()
    ring.rotate()
    data = {"first": first, "statements": ring.rotations()}
    forged = json.loads(json.dumps(ring.rotations()))
    forged[1]["signature"] = forged[0]["signature"]
    data["forged"] = forged
    (tmp_path / "data.json").write_text(json.dumps(data))
    script = tmp_path / "t.js"
    script.write_text(
        r"""
const fs = require("fs"), vm = require("vm");
const ctx = { crypto: globalThis.crypto, TextEncoder, TextDecoder, atob, btoa, console, Uint8Array, setTimeout };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[2], "utf8") + "\n;globalThis.__t = { followRotations, ed25519Support };", ctx);
const d = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
(async () => {
  const t = ctx.__t;
  if (!(await t.ed25519Support())) { console.log(JSON.stringify({ skip: true })); return; }
  const ok = await t.followRotations(d.first, d.statements), bad = await t.followRotations(d.first, d.forged);
  console.log(JSON.stringify({ ok: Object.keys(ok.keys).length, bad: Object.keys(bad.keys).length }));
})();
""",
        encoding="utf-8",
    )
    core = Path(__file__).resolve().parent.parent / "verdictlog" / "console" / "verify-core.js"
    out = json.loads(
        subprocess.run(
            ["node", str(script), str(core), str(tmp_path / "data.json")],
            capture_output=True,
            text=True,
            timeout=60,
            check=True,
        ).stdout
    )
    if out.get("skip"):
        pytest.skip("this Node has no Ed25519 in WebCrypto")
    assert out == {"ok": 3, "bad": 2}
