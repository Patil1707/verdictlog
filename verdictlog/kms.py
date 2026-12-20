"""Signing keys held in a KMS or HSM, named by URI.

    awskms:///<key ID, key ARN, alias/name or alias ARN>
    awskms://<endpoint host[:port]>/<key>      (e.g. a VPC endpoint or a local test KMS)

The URI form is the one Sigstore's cosign uses. The AWS key must be an asymmetric
SIGN_VERIFY key with key spec ECC_NIST_EDWARDS25519. It signs with ED25519_SHA_512
over the raw message, which is plain Ed25519: signatures verify exactly like a
file key's, so verifiers and the record format don't change. AWS KMS keys are
generated and used inside FIPS 140-3 validated HSMs and can't be exported.

The server needs kms:GetPublicKey and kms:Sign on the key, nothing else.
Install the AWS SDK with `pip install "verdictlog[aws]"`.

Other backends (Google Cloud KMS, Azure Key Vault, PKCS#11 HSMs) plug in with
`register_scheme`: a factory takes the URI and returns an object with
`public_raw` (32-byte Ed25519 public key) and `sign(message) -> bytes`.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .keys import Signer

_SCHEMES: dict[str, Callable[[str], Signer]] = {}


def register_scheme(scheme: str, factory: Callable[[str], Signer]) -> None:
    _SCHEMES[scheme] = factory


def signer_from_uri(uri: str) -> Signer:
    scheme = urlsplit(uri).scheme
    factory = _SCHEMES.get(scheme)
    if not factory:
        known = ", ".join(f"{s}://" for s in sorted(_SCHEMES))
        raise ValueError(f"unknown signing key URI {uri!r} (supported: {known})")
    return factory(uri)


def parse_awskms(uri: str) -> tuple[str | None, str, str | None]:
    """awskms URI -> (endpoint URL or None, key, region or None)."""
    if not uri.startswith("awskms://"):
        raise ValueError(f"not an awskms:// URI: {uri!r}")
    host, _, key = uri[len("awskms://") :].partition("/")
    if not key:
        raise ValueError(f"{uri!r} names no key; use awskms:///<key ID, ARN or alias/name>")
    region = key.split(":")[3] if key.startswith("arn:") and key.count(":") >= 5 else None
    return (f"https://{host}" if host else None), key, region


class AwsKmsSigner:
    def __init__(self, uri: str, client: Any = None):
        endpoint, self.key, region = parse_awskms(uri)
        self.uri = uri
        if client is None:
            try:
                import boto3
            except ImportError as e:  # pragma: no cover - depends on the install
                raise RuntimeError('AWS KMS signing needs the AWS SDK: pip install "verdictlog[aws]"') from e
            client = boto3.client("kms", endpoint_url=endpoint, region_name=region)
        self._client = client
        info = client.get_public_key(KeyId=self.key)
        if info.get("KeySpec") != "ECC_NIST_EDWARDS25519" or info.get("KeyUsage") != "SIGN_VERIFY":
            raise ValueError(
                f"{uri}: need an ECC_NIST_EDWARDS25519 SIGN_VERIFY key, "
                f"got {info.get('KeySpec')} {info.get('KeyUsage')}"
            )
        pub = serialization.load_der_public_key(info["PublicKey"])
        if not isinstance(pub, Ed25519PublicKey):
            raise ValueError(f"{uri}: the public key is not Ed25519")
        self.public_raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    def sign(self, message: bytes) -> bytes:
        out = self._client.sign(
            KeyId=self.key, Message=message, MessageType="RAW", SigningAlgorithm="ED25519_SHA_512"
        )
        return bytes(out["Signature"])


register_scheme("awskms", AwsKmsSigner)
