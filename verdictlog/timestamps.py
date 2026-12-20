"""RFC 3161 certified timestamps on checkpoints.

A checkpoint carries the time the log claims it was made, signed by the log
itself. A timestamp authority (TSA) adds independent proof that the checkpoint
existed by a given time: it signs the checkpoint's hash (SHA-256 of the
canonical body) together with its own clock reading. Records in a timestamped
checkpoint can't be backdated past that time, even by whoever runs the log.

Set VL_TIMESTAMP_URLS to one or more TSAs (e.g. https://freetsa.org/tsr,
http://timestamp.digicert.com, or your own). Each checkpoint is sent to every
TSA; replies are checked (granted, our hash, our nonce) and stored in the
insert-only `timestamps` table. With VL_TIMESTAMP_ROOTS (a PEM file of the
TSAs' root certificates) the TSA's signature and certificate chain are checked
too before a token is kept. `verdictlog verify --tsa-roots roots.pem` checks
them independently.

Needs `pip install "verdictlog[timestamps]"` (rfc3161-client).
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CONTENT_TYPE = "application/timestamp-query"
REPLY_TYPE = "application/timestamp-reply"
MAX_REPLY_BYTES = 64 * 1024


class TimestampError(ValueError):
    pass


def _lib():
    try:
        import rfc3161_client
    except ImportError as e:  # pragma: no cover - depends on the install
        raise RuntimeError('RFC 3161 timestamps need: pip install "verdictlog[timestamps]"') from e
    return rfc3161_client


def load_roots(path: str | Path) -> list[Any]:
    """Certificates from a PEM file. Self-signed ones are trust roots; the rest are intermediates."""
    from cryptography import x509

    certs = x509.load_pem_x509_certificates(Path(path).read_bytes())
    if not certs:
        raise ValueError(f"{path} holds no certificates")
    return certs


@dataclass
class Stamp:
    token: str  # base64 of the DER TimeStampResp, as the TSA sent it
    gen_time: datetime  # the TSA's time, UTC


def request(message: bytes) -> tuple[bytes, int]:
    """A DER TimeStampReq over SHA-256(message), with a fresh nonce and the TSA's certificate requested."""
    r = _lib()
    req = r.TimestampRequestBuilder().data(message).hash_algorithm(r.HashAlgorithm.SHA256).build()
    return req.as_bytes(), req.nonce


def _tlv(buf: bytes, off: int) -> tuple[int, int, int]:
    """DER tag, header length and content length at `off`."""
    tag, n = buf[off], buf[off + 1]
    if n < 0x80:
        return tag, 2, n
    k = n & 0x7F
    if not 1 <= k <= 4 or off + 2 + k > len(buf):
        raise ValueError("bad DER length")
    return tag, 2 + k, int.from_bytes(buf[off + 2 : off + 2 + k], "big")


def _children(buf: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    out, off = [], start
    while off < end:
        tag, h, n = _tlv(buf, off)
        out.append((tag, off, off + h + n))
        off += h + n
    if off != end:
        raise ValueError("bad DER nesting")
    return out


def sort_certificate_set(reply: bytes) -> bytes:
    """`reply` with the token's certificate SET in DER order. Several large TSAs (DigiCert, Sectigo)
    send it unsorted; strict DER parsers refuse that. The certificates aren't covered by the TSA's
    signature, so ordering them changes nothing that is signed."""

    def inside(off: int) -> tuple[int, int]:
        _, h, n = _tlv(reply, off)
        return off + h, off + h + n

    resp = inside(0)
    token = _children(reply, *resp)[1]  # status, timeStampToken
    content = _children(reply, *inside(token[1]))[1]  # contentType, [0] content
    signed_data = _children(reply, *inside(content[1]))[0]
    for tag, s, _e in _children(reply, *inside(signed_data[1])):
        if tag == 0xA0:  # certificates [0] IMPLICIT SET OF
            a, b = inside(s)
            certs = sorted(reply[x:y] for _, x, y in _children(reply, a, b))
            return reply[:a] + b"".join(certs) + reply[b:]
    return reply


def _decode(reply: bytes):
    r = _lib()
    try:
        return r.decode_timestamp_response(reply)
    except ValueError as first:
        try:
            return r.decode_timestamp_response(sort_certificate_set(reply))
        except (ValueError, IndexError):
            raise first from None


def check(reply: bytes, message: bytes, nonce: int | None = None, certs: list[Any] | None = None) -> datetime:
    """The TSA's time from `reply` if it is a granted timestamp over SHA-256(message) (and `nonce`);
    with `certs`, the TSA's signature and certificate chain must also verify. Raises TimestampError."""
    r = _lib()
    try:
        resp = _decode(reply)
    except Exception as e:
        raise TimestampError(f"not an RFC 3161 reply ({type(e).__name__})") from e
    if r.PKIStatus(resp.status) != r.PKIStatus.GRANTED:
        raise TimestampError(f"timestamp not granted (status {resp.status})")
    info = resp.tst_info
    if info.message_imprint.message != hashlib.sha256(message).digest():
        raise TimestampError("timestamp is for a different checkpoint")
    if nonce is not None and info.nonce != nonce:
        raise TimestampError("timestamp nonce doesn't match the request (replayed reply?)")
    if certs:
        b = r.VerifierBuilder()
        for c in certs:
            b = b.add_root_certificate(c) if c.issuer == c.subject else b.add_intermediate_certificate(c)
        try:
            b.build().verify_message(resp, message)
        except Exception as e:
            raise TimestampError(f"timestamp signature or certificate chain doesn't verify: {e}") from e
    t = info.gen_time
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def fetch(client: Any, url: str, message: bytes, certs: list[Any] | None = None) -> Stamp:
    """Ask the TSA at `url` to timestamp `message`. `client` is an httpx.Client."""
    der, nonce = request(message)
    resp = client.post(url, content=der, headers={"Content-Type": CONTENT_TYPE, "Accept": REPLY_TYPE})
    if resp.status_code != 200:
        raise TimestampError(f"TSA answered {resp.status_code}")
    if len(resp.content) > MAX_REPLY_BYTES:
        raise TimestampError("TSA reply too large")
    t = check(resp.content, message, nonce, certs)
    return Stamp(base64.b64encode(resp.content).decode("ascii"), t)
