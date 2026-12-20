"""A real RFC 3161 timestamp authority for tests: OpenSSL's `ts -reply` with a throwaway CA."""

from __future__ import annotations

import datetime
import shutil
import subprocess
from pathlib import Path

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

OPENSSL = shutil.which("openssl")


def _ok() -> bool:
    if not OPENSSL:
        return False
    r = subprocess.run([OPENSSL, "ts", "-help"], capture_output=True, text=True, check=False)
    return "reply" in (r.stdout + r.stderr)


needs_openssl_ts = pytest.mark.skipif(not _ok(), reason="needs the openssl command with `ts`")


def _cert(name, key, issuer, issuer_key, ca: bool):
    now = datetime.datetime.now(datetime.timezone.utc)
    b = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False
        )
    )
    if ca:
        b = b.add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True
        )
    else:
        b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
        b = b.add_extension(
            x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True
        )
    return b.sign(issuer_key, hashes.SHA256())


class LocalTSA:
    """Answers POSTs like a TSA. `mode`: "ok", "wrong-hash" (stamps other data), "replay" (sends an
    old reply), "down" (HTTP 503), "unsorted" (certificate SET out of DER order, as some TSAs send)."""

    def __init__(self, d: Path):
        self.dir = d
        d.mkdir(parents=True, exist_ok=True)
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test TSA Root")])
        self.ca = _cert("Test TSA Root", ca_key, ca_name, ca_key, ca=True)
        tsa_key = ec.generate_private_key(ec.SECP256R1())
        self.cert = _cert("Test TSA", tsa_key, ca_name, ca_key, ca=False)
        pem = serialization.Encoding.PEM
        (d / "ca.pem").write_bytes(self.ca.public_bytes(pem))
        (d / "tsa.pem").write_bytes(self.cert.public_bytes(pem))
        (d / "tsa.key").write_bytes(
            tsa_key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        )
        (d / "serial").write_text("01\n")
        posix = d.as_posix()  # OpenSSL config treats backslashes as escapes (Windows paths)
        (d / "ts.cnf").write_text(
            "[ tsa ]\ndefault_tsa = t\n[ t ]\n"
            f"serial = {posix}/serial\nsigner_cert = {posix}/tsa.pem\nsigner_key = {posix}/tsa.key\n"
            f"certs = {posix}/ca.pem\n"
            "signer_digest = sha256\ndefault_policy = 1.2.3.4.1\ndigests = sha256\n"
            "accuracy = secs:1\nordering = no\ntsa_name = no\ness_cert_id_chain = no\n"
            "ess_cert_id_alg = sha256\n"
        )
        self.roots = d / "ca.pem"
        self.mode = "ok"
        self.last: bytes | None = None
        self.requests = 0

    def _reply(self, query: bytes) -> bytes:
        q = self.dir / "q.tsq"
        q.write_bytes(query)
        out = self.dir / "r.tsr"
        subprocess.run(
            [
                OPENSSL,
                "ts",
                "-reply",
                "-config",
                str(self.dir / "ts.cnf"),
                "-queryfile",
                str(q),
                "-out",
                str(out),
            ],
            check=True,
            capture_output=True,
        )
        return out.read_bytes()

    def post(self, url, content=b"", headers=None, **kw):
        self.requests += 1
        req = httpx.Request("POST", url)
        if self.mode == "down":
            return httpx.Response(503, request=req)
        if self.mode == "replay" and self.last:
            return httpx.Response(200, content=self.last, request=req)
        if self.mode == "wrong-hash":
            from verdictlog import timestamps

            content, _ = timestamps.request(b"something else entirely")
        body = self._reply(content)
        if self.mode == "unsorted":
            body = unsort_certificates(body)
        self.last = body
        return httpx.Response(200, content=body, request=req)


def unsort_certificates(reply: bytes) -> bytes:
    """Reverse the token's certificate SET so it is no longer in DER order (needs two certificates)."""
    from verdictlog.timestamps import _children, _tlv

    def inside(off):
        _, h, n = _tlv(reply, off)
        return off + h, off + h + n

    tok = _children(reply, *inside(0))[1]
    content = _children(reply, *inside(tok[1]))[1]
    sd = _children(reply, *inside(content[1]))[0]
    for tag, s, _ in _children(reply, *inside(sd[1])):
        if tag == 0xA0:
            a, b = inside(s)
            certs = sorted((reply[x:y] for _, x, y in _children(reply, a, b)), reverse=True)
            assert len(certs) >= 2
            return reply[:a] + b"".join(certs) + reply[b:]
    raise AssertionError("no certificates in the reply")
