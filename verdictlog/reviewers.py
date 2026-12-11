"""Proof of clinical review: reviewer signatures, credential checks, evidence viewed.

Three things a regulator asks about an AI-assisted denial, and how Verdictlog
records each one in the same tamper-evident log:

1. "Did that clinician really make this decision?"
   The reviewer holds their own Ed25519 key (on their device, never on the
   ledger). They sign the review event; the ledger checks the signature on
   arrival, and the independent verifier and the browser check it again.
   Keys are tied to a reviewer by a `reviewer.enrolled` event.

2. "Was the reviewer licensed?"
   `credential.verified` records a lookup in the public NPI registry (NPPES):
   NPI active, individual provider, licence listed for the state. The registry
   response is fingerprinted so the check can be shown later. NPPES is not
   primary-source licence verification; plug in a state board or a
   credentials-verification service through the same event when you need it.

3. "Did they actually look at the case?"
   `review.evidence_viewed` records which items the reviewer opened (as keyed
   fingerprints, never the content) and for how long, before deciding.

    from verdictlog.reviewers import ReviewerKey
    key = ReviewerKey.generate()                 # once, on the reviewer's device
    signed = key.sign({"type": "decision.reviewed", "subject": "case-8812", "outcome": "deny",
                       "occurred_at": "2026-12-11T15:04:05Z",
                       "actor": {"type": "human", "id": "ph-101", "role": "physician"}})
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .canonical import canonical_bytes

REVIEW_DOMAIN = b"verdictlog.review/v1\n"
NPPES_URL = "https://npiregistry.cms.hhs.gov/api/"


# ---------- signatures ----------
def review_signing_bytes(event_payload: dict) -> bytes:
    """What a reviewer signs: a domain prefix plus the canonical event as the
    ledger stores it (all defaults filled in), without the attestation itself."""
    body = {k: v for k, v in event_payload.items() if k != "attestation"}
    return REVIEW_DOMAIN + canonical_bytes(body)


def verify_attestation(event_payload: dict) -> bool:
    att = event_payload.get("attestation")
    if not att or att.get("alg") != "ed25519":
        return False
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(att["key"])).verify(
            bytes.fromhex(att["sig"]), review_signing_bytes(event_payload))
        return True
    except (InvalidSignature, ValueError, KeyError):
        return False


class ReviewerKey:
    """A reviewer's own signing key. Keep the private part on their device."""

    def __init__(self, private_key: Ed25519PrivateKey):
        self._key = private_key

    @classmethod
    def generate(cls) -> "ReviewerKey":
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_private_hex(cls, hex_key: str) -> "ReviewerKey":
        return cls(Ed25519PrivateKey.from_private_bytes(bytes.fromhex(hex_key)))

    @property
    def private_hex(self) -> str:
        return self._key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                       serialization.NoEncryption()).hex()

    @property
    def public_hex(self) -> str:
        return self._key.public_key().public_bytes(serialization.Encoding.Raw,
                                                   serialization.PublicFormat.Raw).hex()

    def sign(self, event: dict) -> dict:
        """Return a copy of a decision.reviewed event with this reviewer's signature.

        The event must carry occurred_at, so the signature also covers when the
        reviewer decided."""
        from .schema import Event
        if not event.get("occurred_at"):
            raise ValueError("a signed review needs occurred_at")
        clean = Event.model_validate({k: v for k, v in event.items() if k != "attestation"}).payload()
        sig = self._key.sign(review_signing_bytes(clean))
        return dict(clean, attestation={"alg": "ed25519", "key": self.public_hex, "sig": sig.hex()})


# ---------- event builders ----------
def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def enrollment_event(reviewer_id: str, public_key_hex: str, role: str, npi: str | None = None,
                     enrolled_by: str = "credentialing", occurred_at: str | None = None) -> dict:
    attrs = {"public_key": public_key_hex, "role": role} | ({"npi": npi} if npi else {})
    return {"type": "reviewer.enrolled", "subject": reviewer_id, "occurred_at": occurred_at or utc_now(),
            "actor": {"type": "system", "id": enrolled_by}, "attrs": attrs}


def evidence_viewed_event(subject: str, reviewer_id: str, role: str, items: dict[str, str],
                          duration_ms: int | None = None, occurred_at: str | None = None) -> dict:
    """items: {name: keyed fingerprint} of what the reviewer opened, e.g. from Fingerprinter.digest()."""
    ev = {"type": "review.evidence_viewed", "subject": subject, "evidence": dict(items),
          "occurred_at": occurred_at or utc_now(),
          "actor": {"type": "human", "id": reviewer_id, "role": role}}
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
        out.update({
            "enumeration_type": res.get("enumeration_type"),
            "status": (res.get("basic") or {}).get("status"),
            "taxonomies": [{"code": t.get("code"), "desc": t.get("desc"), "primary": bool(t.get("primary")),
                            "state": t.get("state"), "license": t.get("license")}
                           for t in res.get("taxonomies") or []],
        })
    return out


def credential_event(reviewer_id: str, npi: str, lookup: dict, license_state: str | None = None,
                     valid_days: int = 90, source: str = "nppes", checked_by: str = "credentialing",
                     checked_at: datetime | None = None) -> dict:
    """Turn a registry lookup into a credential.verified event (outcome verified or failed)."""
    problems = []
    if not lookup.get("found"):
        problems.append(lookup.get("error") or "npi_not_found")
    else:
        if lookup.get("enumeration_type") != "NPI-1":
            problems.append("not_an_individual_provider")
        if lookup.get("status") != "A":
            problems.append("npi_not_active")
        if license_state and not any(t.get("state") == license_state and t.get("license")
                                     for t in lookup.get("taxonomies", [])):
            problems.append(f"no_license_listed_for_{license_state.lower()}")
    now = checked_at or datetime.now(timezone.utc)
    primary = next((t for t in lookup.get("taxonomies", []) if t.get("primary")), None) or \
        (lookup.get("taxonomies") or [None])[0]
    attrs = {"source": source, "npi": npi, "checked_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
             "expires_at": (now + timedelta(days=valid_days)).strftime("%Y-%m-%dT%H:%M:%SZ")}
    if lookup.get("status"):
        attrs["npi_status"] = lookup["status"]
    if primary and primary.get("code"):
        attrs["taxonomy"] = primary["code"]
    if license_state:
        attrs["license_state"] = license_state
    ev = {"type": "credential.verified", "subject": reviewer_id, "outcome": "failed" if problems else "verified",
          "occurred_at": attrs["checked_at"], "reasons": problems[:20],
          "actor": {"type": "system", "id": checked_by}, "attrs": attrs}
    if lookup.get("response_sha256"):
        ev["evidence"] = {"registry_response": lookup["response_sha256"]}
    return ev
