"""Signing keys held in a KMS: the key URI, the AWS KMS signer, and moving a running log onto it."""

import pytest
from _db import db_url
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from verdictlog import kms, service
from verdictlog import verifier as V
from verdictlog.api import create_app
from verdictlog.config import Settings
from verdictlog.db import make_engine
from verdictlog.keys import KeyRing, follow_rotations, verify
from verdictlog.models import Base


class FakeKms:
    """Behaves like boto3's KMS client for an ECC_NIST_EDWARDS25519 key: the private key never leaves it."""

    def __init__(self, spec="ECC_NIST_EDWARDS25519", usage="SIGN_VERIFY"):
        self._keys: dict[str, Ed25519PrivateKey] = {}
        self.spec, self.usage, self.calls = spec, usage, []

    def _key(self, key_id):
        return self._keys.setdefault(key_id, Ed25519PrivateKey.generate())

    def get_public_key(self, KeyId):
        der = (
            self._key(KeyId)
            .public_key()
            .public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        )
        return {"KeyId": KeyId, "PublicKey": der, "KeySpec": self.spec, "KeyUsage": self.usage}

    def sign(self, KeyId, Message, MessageType, SigningAlgorithm):
        self.calls.append((KeyId, MessageType, SigningAlgorithm))
        if (MessageType, SigningAlgorithm) != ("RAW", "ED25519_SHA_512"):
            raise ValueError("KMS: ED25519_SHA_512 requires MessageType RAW")
        if not 1 <= len(Message) <= 4096:
            raise ValueError("KMS: message must be 1-4096 bytes")
        return {
            "KeyId": KeyId,
            "Signature": self._key(KeyId).sign(Message),
            "SigningAlgorithm": SigningAlgorithm,
        }


@pytest.fixture
def fake_kms(monkeypatch):
    client = FakeKms()
    monkeypatch.setitem(kms._SCHEMES, "awskms", lambda uri: kms.AwsKmsSigner(uri, client=client))
    return client


@pytest.mark.parametrize(
    "uri, want",
    [
        ("awskms:///alias/verdictlog", (None, "alias/verdictlog", None)),
        (
            "awskms:///1234abcd-12ab-34cd-56ef-1234567890ab",
            (None, "1234abcd-12ab-34cd-56ef-1234567890ab", None),
        ),
        (
            "awskms:///arn:aws:kms:eu-west-1:111122223333:key/abc",
            (None, "arn:aws:kms:eu-west-1:111122223333:key/abc", "eu-west-1"),
        ),
        ("awskms://localhost:4566/alias/test", ("https://localhost:4566", "alias/test", None)),
    ],
)
def test_awskms_uris_follow_the_cosign_form(uri, want):
    assert kms.parse_awskms(uri) == want


def test_bad_key_uris_are_refused():
    with pytest.raises(ValueError, match="names no key"):
        kms.parse_awskms("awskms://")
    with pytest.raises(ValueError, match="unknown signing key URI"):
        kms.signer_from_uri("vault://transit/keys/x")


def test_kms_keys_sign_like_file_keys_and_no_file_key_is_made(tmp_path, fake_kms):
    ring = KeyRing(tmp_path / "k", ["awskms:///alias/log"])
    assert not list((tmp_path / "k").glob("*.pem"))  # nothing private on disk
    kid, sig = ring.sign(b"\x01" * 32)
    assert kid == ring.active.key_id and verify(ring.active.public_hex, b"\x01" * 32, sig)
    assert fake_kms.calls[-1] == ("alias/log", "RAW", "ED25519_SHA_512")
    assert ring.describe() == [{"key_id": kid, "source": "awskms:///alias/log", "active": True}]
    with pytest.raises(ValueError, match="held externally"):
        ring.rotate()


def test_moving_from_a_file_key_to_kms_is_a_signed_rotation(tmp_path, fake_kms):
    old = KeyRing(tmp_path / "k")
    pinned = {old.active.key_id: old.active.public_hex}
    ring = KeyRing(tmp_path / "k", ["awskms:///alias/log-2026", "awskms:///alias/log-2027"])
    assert [k["source"] for k in ring.describe()] == [
        "file",
        "awskms:///alias/log-2026",
        "awskms:///alias/log-2027",
    ]
    assert ring.describe()[-1]["active"]
    keys, problems = follow_rotations(pinned, ring.rotations())
    assert problems == [] and set(keys) == {k["key_id"] for k in ring.public_keys()}
    assert KeyRing(tmp_path / "k", ["awskms:///alias/log-2026", "awskms:///alias/log-2027"]).rotations() == (
        ring.rotations()
    )  # signed once, not again on every start


def test_a_kms_key_of_the_wrong_kind_is_refused(tmp_path, monkeypatch):
    client = FakeKms(spec="ECC_NIST_P256")
    with pytest.raises(ValueError, match="need an ECC_NIST_EDWARDS25519 SIGN_VERIFY key"):
        kms.AwsKmsSigner("awskms:///alias/x", client=client)


def test_a_signature_that_does_not_verify_is_never_used(tmp_path):
    class Broken:
        public_raw = (
            Ed25519PrivateKey.generate()
            .public_key()
            .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        )

        def sign(self, message):
            return b"\x00" * 64

    ring = KeyRing(tmp_path / "k", [Broken()])
    with pytest.raises(RuntimeError, match="doesn't verify"):
        ring.sign(b"x" * 32)


def test_a_log_signed_in_kms_verifies_end_to_end(tmp_path, fake_kms):
    settings = Settings(
        database_url=db_url(tmp_path),
        keys_dir=str(tmp_path / "keys"),
        signing_keys=("awskms:///alias/log",),
        checkpoint_interval_seconds=0,
        self_check_interval_seconds=0,
    )
    app = create_app(settings)
    S = sessionmaker(make_engine(settings.database_url), expire_on_commit=False)
    Base.metadata.create_all(S.kw["bind"])
    with S() as s:
        org = service.create_org(s, "acme", "Acme")
        key = service.create_api_key(s, org, ["events:write", "records:read", "checkpoints:write"])
        service.create_stream(s, org, "pa", "generic.v1")
        s.commit()
    with TestClient(app) as c:
        h = {"Authorization": f"Bearer {key}"}
        for i in range(5):
            ev = {"type": "action.executed", "subject": f"c-{i}", "actor": {"type": "system", "id": "x"}}
            assert c.post("/v1/streams/pa/events", json=ev, headers=h).status_code == 201
        assert c.post("/v1/streams/pa/checkpoints", headers=h).status_code in (200, 201)
        published = {k["key_id"]: k["public_key"] for k in c.get("/v1/keys").json()["keys"]}
        proof = c.get("/v1/streams/pa/proofs/inclusion", params={"seq": 3}, headers=h).json()
    assert V.check_inclusion(proof, published)
    assert {kid for kid, _, _ in fake_kms.calls} == {"alias/log"}
