"""Proof of clinical review: reviewer signatures, credential checks, evidence viewed.

Three things a regulator asks about an AI-assisted denial, and how Verdictlog
records each one in the same tamper-evident log:

1. "Did that clinician really make this decision?"
   The reviewer signs the review event with a key that never leaves them:
   either a passkey (W3C WebAuthn: Face ID, Touch ID, Windows Hello, a
   security key) or an Ed25519 key held by their app. For a passkey the
   WebAuthn challenge is the SHA-256 of the exact decision, so the
   authenticator's signature covers that decision and nothing else. The
   ledger checks the signature on arrival; the independent verifier and the
   browser check it again, against the key a `reviewer.enrolled` event tied
   to that reviewer earlier in the log.

2. "Was the reviewer licensed?"
   Two separate `credential.verified` records, because CMS is explicit that
   an NPI does not show a provider is licensed:
   - check "npi": a lookup in the public NPI registry (NPPES) - NPI active,
     individual provider. The registry response is fingerprinted.
   - check "state_license": the licence status from the state licensing
     board or a credentials-verification service (CVO), with the board's
     expiry date and a fingerprint of the board's record.

3. "Did they actually look at the case?"
   `review.evidence_viewed` records which items the reviewer opened (as keyed
   fingerprints, never the content) and for how long, before deciding.

    from verdictlog.reviewers import ReviewerKey
    key = ReviewerKey.generate()                 # once, on the reviewer's device
    signed = key.sign({"type": "decision.reviewed", "subject": "case-8812", "outcome": "deny",
                       "occurred_at": "2026-12-11T15:04:05Z",
                       "actor": {"type": "human", "id": "ph-101", "role": "physician"}},
                      org="acme-health", stream="prior-auth")

The signature covers the organisation and stream too, so a signed review
can't be replayed into another log.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .canonical import canonical_bytes

REVIEW_DOMAIN = b"verdictlog.review/v2\n"
NPPES_URL = "https://npiregistry.cms.hhs.gov/api/"


# ---------- signatures ----------
def review_signing_bytes(event_payload: dict, org: str, stream: str) -> bytes:
    """What a reviewer signs: a domain prefix, the log it is meant for ("org/stream"),
    then the canonical event as the ledger stores it (all defaults filled in),
    without the attestation itself. Binding the log stops a signed review from
    being replayed into another organisation's or stream's record."""
    if not org or not stream or "/" in org or "/" in stream or "\n" in org + stream:
        raise ValueError("a review signature must name the org and stream it is for")
    body = {k: v for k, v in event_payload.items() if k != "attestation"}
    return REVIEW_DOMAIN + f"{org}/{stream}\n".encode() + canonical_bytes(body)


def review_challenge(event_payload: dict, org: str, stream: str) -> bytes:
    """The WebAuthn challenge for a review: SHA-256 of the signing bytes (32 bytes)."""
    return hashlib.sha256(review_signing_bytes(event_payload, org, stream)).digest()


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


COSE_ALGS = {"-7": "ES256", "-8": "EdDSA"}  # the passkey algorithms accepted
UP, UV = 0x01, 0x04  # WebAuthn authenticator-data flags


def attestation_key(att: dict) -> str | None:
    """The public key a signature claims, in the form enrollment records it."""
    return att.get("key") if att.get("alg") == "ed25519" else att.get("public_key")


def enrollment_key(attrs: dict) -> str | None:
    return attrs.get("public_key") or attrs.get("webauthn_public_key")


def _verify_spki(spki_b64: str, signature: bytes, data: bytes) -> None:
    pub = serialization.load_der_public_key(b64url_decode(spki_b64))
    if isinstance(pub, ec.EllipticCurvePublicKey):
        if pub.curve.name != "secp256r1":
            raise ValueError("only P-256 passkeys are accepted")
        pub.verify(signature, data, ec.ECDSA(hashes.SHA256()))
    elif isinstance(pub, Ed25519PublicKey):
        pub.verify(signature, data)
    else:
        raise ValueError("unsupported passkey algorithm (use ES256 or EdDSA)")


def attestation_problem(
    event_payload: dict, org: str, stream: str, enrollment: dict | None = None
) -> str | None:
    """Why a review signature doesn't hold, or None if it does.

    Without `enrollment` this checks the signature and, for passkeys, the
    challenge binding and the user-presence and user-verification flags.
    With the reviewer's enrollment attrs it also checks the key matches and,
    for passkeys, the credential, relying-party id and origin."""
    att = event_payload.get("attestation")
    if not att:
        return "no reviewer signature"
    if enrollment is not None and enrollment_key(enrollment) != attestation_key(att):
        return "signed with a key not enrolled for this reviewer"
    try:
        if att.get("alg") == "ed25519":
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(att["key"])).verify(
                bytes.fromhex(att["sig"]), review_signing_bytes(event_payload, org, stream)
            )
            return None
        if att.get("alg") != "webauthn":
            return "unknown signature type"
        cdj = b64url_decode(att["client_data_json"])
        cd = json.loads(cdj)
        auth_data = b64url_decode(att["authenticator_data"])
        if cd.get("type") != "webauthn.get":
            return "passkey response is not an authentication assertion"
        if cd.get("challenge") != b64url_encode(review_challenge(event_payload, org, stream)):
            return "passkey signed a different decision (challenge mismatch)"
        if cd.get("crossOrigin"):
            return "passkey assertion was made cross-origin"
        if len(auth_data) < 37:
            return "authenticator data too short"
        if not auth_data[32] & UP:
            return "authenticator did not confirm user presence"
        if not auth_data[32] & UV:
            return "authenticator did not verify the user (biometric or PIN)"
        _verify_spki(
            att["public_key"], b64url_decode(att["signature"]), auth_data + hashlib.sha256(cdj).digest()
        )
        if enrollment is not None:
            if hashlib.sha256(b64url_decode(att["credential_id"])).hexdigest() != enrollment.get(
                "credential_id_sha256"
            ):
                return "passkey credential is not the one enrolled"
            if auth_data[:32] != hashlib.sha256(enrollment.get("rp_id", "").encode()).digest():
                return "passkey was used for a different site (RP ID mismatch)"
            if cd.get("origin") != enrollment.get("origin"):
                return "passkey was used from a different origin"
        return None
    except (InvalidSignature, ValueError, KeyError, TypeError, UnicodeDecodeError):
        return "reviewer signature invalid"


def verify_attestation(event_payload: dict, org: str, stream: str, enrollment: dict | None = None) -> bool:
    return attestation_problem(event_payload, org, stream, enrollment) is None


class ReviewerKey:
    """A reviewer's own signing key. Keep the private part on their device."""

    def __init__(self, private_key: Ed25519PrivateKey):
        self._key = private_key

    @classmethod
    def generate(cls) -> ReviewerKey:
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_private_hex(cls, hex_key: str) -> ReviewerKey:
        return cls(Ed25519PrivateKey.from_private_bytes(bytes.fromhex(hex_key)))

    @property
    def private_hex(self) -> str:
        return self._key.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        ).hex()

    @property
    def public_hex(self) -> str:
        return (
            self._key.public_key()
            .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            .hex()
        )

    def sign(self, event: dict, org: str, stream: str) -> dict:
        """Return a copy of a decision.reviewed event with this reviewer's signature,
        for the log `org`/`stream` only.

        The event must carry occurred_at, so the signature also covers when the
        reviewer decided."""
        from .schema import Event

        if not event.get("occurred_at"):
            raise ValueError("a signed review needs occurred_at")
        clean = Event.model_validate({k: v for k, v in event.items() if k != "attestation"}).payload()
        sig = self._key.sign(review_signing_bytes(clean, org, stream))
        return dict(clean, attestation={"alg": "ed25519", "key": self.public_hex, "sig": sig.hex()})


class SoftwarePasskey:
    """A software stand-in for a WebAuthn authenticator, for tests and demos only.

    It produces the same assertion format a real passkey does (ES256, user
    present and verified), but its private key lives in memory: it proves
    nothing about a real person. Use real passkeys in a browser for that
    (see the console's Reviewer page)."""

    def __init__(self, rp_id: str = "localhost", origin: str = "http://localhost:8030"):
        self._key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = os.urandom(16)
        self.rp_id, self.origin = rp_id, origin
        self._count = 0

    @property
    def public_key_spki(self) -> str:
        return b64url_encode(
            self._key.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )

    def enrollment_event(self, reviewer_id: str, role: str, npi: str | None = None, **kw) -> dict:
        return webauthn_enrollment_event(
            reviewer_id,
            role,
            self.public_key_spki,
            "-7",
            self.credential_id,
            self.rp_id,
            self.origin,
            npi=npi,
            **kw,
        )

    def sign(self, event: dict, org: str, stream: str, user_verified: bool = True) -> dict:
        from .schema import Event

        if not event.get("occurred_at"):
            raise ValueError("a signed review needs occurred_at")
        clean = Event.model_validate({k: v for k, v in event.items() if k != "attestation"}).payload()
        self._count += 1
        auth_data = (
            hashlib.sha256(self.rp_id.encode()).digest()
            + bytes([UP | (UV if user_verified else 0)])
            + self._count.to_bytes(4, "big")
        )
        cdj = json.dumps(
            {
                "type": "webauthn.get",
                "challenge": b64url_encode(review_challenge(clean, org, stream)),
                "origin": self.origin,
                "crossOrigin": False,
            },
            separators=(",", ":"),
        ).encode()
        sig = self._key.sign(auth_data + hashlib.sha256(cdj).digest(), ec.ECDSA(hashes.SHA256()))
        return dict(
            clean,
            attestation={
                "alg": "webauthn",
                "public_key": self.public_key_spki,
                "credential_id": b64url_encode(self.credential_id),
                "authenticator_data": b64url_encode(auth_data),
                "client_data_json": b64url_encode(cdj),
                "signature": b64url_encode(sig),
            },
        )


# ---------- event builders ----------
def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def enrollment_event(
    reviewer_id: str,
    public_key_hex: str,
    role: str,
    npi: str | None = None,
    enrolled_by: str = "credentialing",
    occurred_at: str | None = None,
) -> dict:
    attrs = {"public_key": public_key_hex, "role": role} | ({"npi": npi} if npi else {})
    return {
        "type": "reviewer.enrolled",
        "subject": reviewer_id,
        "occurred_at": occurred_at or utc_now(),
        "actor": {"type": "system", "id": enrolled_by},
        "attrs": attrs,
    }


def webauthn_enrollment_event(
    reviewer_id: str,
    role: str,
    public_key_spki: str,
    cose_alg: str,
    credential_id: bytes | str,
    rp_id: str,
    origin: str,
    npi: str | None = None,
    enrolled_by: str = "credentialing",
    occurred_at: str | None = None,
) -> dict:
    """Enroll a reviewer's passkey. public_key_spki is base64url SPKI DER (what the browser's
    AuthenticatorAttestationResponse.getPublicKey() returns); cose_alg is "-7" (ES256) or "-8" (EdDSA)."""
    cred = b64url_decode(credential_id) if isinstance(credential_id, str) else credential_id
    attrs = {
        "webauthn_public_key": public_key_spki,
        "webauthn_alg": cose_alg,
        "credential_id_sha256": hashlib.sha256(cred).hexdigest(),
        "rp_id": rp_id,
        "origin": origin,
        "role": role,
    } | ({"npi": npi} if npi else {})
    return {
        "type": "reviewer.enrolled",
        "subject": reviewer_id,
        "occurred_at": occurred_at or utc_now(),
        "actor": {"type": "system", "id": enrolled_by},
        "attrs": attrs,
    }


def evidence_viewed_event(
    subject: str,
    reviewer_id: str,
    role: str,
    items: dict[str, str],
    duration_ms: int | None = None,
    occurred_at: str | None = None,
) -> dict:
    """items: {name: keyed fingerprint} of what the reviewer opened, e.g. from Fingerprinter.digest()."""
    ev: dict[str, Any] = {
        "type": "review.evidence_viewed",
        "subject": subject,
        "evidence": dict(items),
        "occurred_at": occurred_at or utc_now(),
        "actor": {"type": "human", "id": reviewer_id, "role": role},
    }
    if duration_ms is not None:
        ev["duration_ms"] = duration_ms
    return ev


# ---------- NPI registry ----------
def npi_is_valid(npi: str) -> bool:
    """Format and check digit (Luhn over the 80840 prefix), per the CMS NPI standard."""
    if not (isinstance(npi, str) and len(npi) == 10 and npi.isdigit() and npi[0] in "12"):
        return False
    total = 24  # the 80840 prefix contributes 24 to the Luhn sum
    for i, ch in enumerate(reversed(npi[:9])):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            d = d - 9 if d > 9 else d
        total += d
    return (10 - total % 10) % 10 == int(npi[9])


def lookup_npi(npi: str, transport=None, base_url: str = NPPES_URL, timeout: float = 15.0) -> dict:
    """Look an NPI up in the public NPPES registry. Returns a summary plus a
    SHA-256 of the exact response, so the check can be evidenced later."""
    import httpx

    if not npi_is_valid(npi):
        return {"found": False, "error": "invalid NPI format or check digit", "response_sha256": None}
    with httpx.Client(transport=transport, timeout=timeout) as http:
        r = http.get(base_url, params={"version": "2.1", "number": npi})
    r.raise_for_status()
    raw = r.content
    data = r.json()
    results = data.get("results") or []
    out = {"found": bool(results), "response_sha256": hashlib.sha256(raw).hexdigest()}
    if results:
        res = results[0]
        out.update(
            {
                "enumeration_type": res.get("enumeration_type"),
                "status": (res.get("basic") or {}).get("status"),
                "taxonomies": [
                    {
                        "code": t.get("code"),
                        "desc": t.get("desc"),
                        "primary": bool(t.get("primary")),
                        "state": t.get("state"),
                        "license": t.get("license"),
                    }
                    for t in res.get("taxonomies") or []
                ],
            }
        )
    return out


def credential_event(
    reviewer_id: str,
    npi: str,
    lookup: dict,
    license_state: str | None = None,
    valid_days: int = 90,
    source: str = "nppes",
    checked_by: str = "credentialing",
    checked_at: datetime | None = None,
) -> dict:
    """Turn a registry lookup into a credential.verified event (outcome verified or failed)."""
    problems = []
    if not lookup.get("found"):
        problems.append(lookup.get("error") or "npi_not_found")
    else:
        if lookup.get("enumeration_type") != "NPI-1":
            problems.append("not_an_individual_provider")
        if lookup.get("status") != "A":
            problems.append("npi_not_active")
        if license_state and not any(
            t.get("state") == license_state and t.get("license") for t in lookup.get("taxonomies", [])
        ):
            problems.append(f"no_license_listed_for_{license_state.lower()}")
    now = checked_at or datetime.now(timezone.utc)
    primary = (
        next((t for t in lookup.get("taxonomies", []) if t.get("primary")), None)
        or (lookup.get("taxonomies") or [None])[0]
    )
    attrs = {
        "check": "npi",
        "source": source,
        "npi": npi,
        "checked_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": (now + timedelta(days=valid_days)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if lookup.get("status"):
        attrs["npi_status"] = lookup["status"]
    if primary and primary.get("code"):
        attrs["taxonomy"] = primary["code"]
    if license_state:
        attrs["license_state"] = license_state
    ev = {
        "type": "credential.verified",
        "subject": reviewer_id,
        "outcome": "failed" if problems else "verified",
        "occurred_at": attrs["checked_at"],
        "reasons": problems[:20],
        "actor": {"type": "system", "id": checked_by},
        "attrs": attrs,
    }
    if lookup.get("response_sha256"):
        ev["evidence"] = {"registry_response": lookup["response_sha256"]}
    return ev


LICENSE_ACTIVE = {"active", "current", "clear"}


def license_check_event(
    reviewer_id: str,
    state: str,
    license_number: str,
    status: str,
    source: str,
    license_expires: str | None = None,
    valid_days: int = 365,
    evidence_sha256: str | None = None,
    checked_by: str = "credentialing",
    checked_at: datetime | None = None,
) -> dict:
    """Record a state licence verification (check "state_license").

    source names where the status came from: the state board (e.g. "ca-medical-board")
    or a credentials-verification service. evidence_sha256 should fingerprint the
    board's record (its page, PDF or API response) so the check can be shown later.
    The check counts as current until the earlier of the board's expiry date and
    checked_at + valid_days."""
    if not (len(state) == 2 and state.isalpha()):
        raise ValueError("state must be a two-letter code, e.g. CA")
    state = state.upper()
    now = checked_at or datetime.now(timezone.utc)
    status_l = status.strip().lower()
    problems = [] if status_l in LICENSE_ACTIVE else [f"license_{status_l.replace(' ', '_')}"[:80]]
    until = now + timedelta(days=valid_days)
    if license_expires:
        board_exp = datetime.fromisoformat(license_expires).replace(tzinfo=timezone.utc) + timedelta(days=1)
        if board_exp <= now:
            problems.append("license_expired")
        until = min(until, board_exp)
    attrs = {
        "check": "state_license",
        "source": source,
        "license_state": state,
        "license_number": license_number,
        "license_status": status_l,
        "checked_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": until.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if license_expires:
        attrs["license_expires"] = license_expires
    ev = {
        "type": "credential.verified",
        "subject": reviewer_id,
        "outcome": "failed" if problems else "verified",
        "occurred_at": attrs["checked_at"],
        "reasons": problems,
        "actor": {"type": "system", "id": checked_by},
        "attrs": attrs,
    }
    if evidence_sha256:
        ev["evidence"] = {"board_record": evidence_sha256}
    return ev
