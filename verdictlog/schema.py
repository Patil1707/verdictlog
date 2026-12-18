"""The decision-event spec (v1).

One generic event shape covers any AI-assisted decision; industry profiles
(see profiles.py) add allowed values and compliance rules on top.

Never put personal data in an event. `subject` must be a pseudonymous case
reference, and anything sensitive goes in `evidence` as a keyed fingerprint
(HMAC-SHA256 made by the SDK with a secret only the customer holds).
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
Hex64 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Ref = Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._:/@-]+$")]
Short = Annotated[str, Field(min_length=1, max_length=80)]
Token = Annotated[str, Field(min_length=1, max_length=40, pattern=r"^[a-z0-9_.-]+$")]
ModelDigest = Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{64}$")]
Decimal01 = Annotated[str, Field(pattern=r"^(0(\.\d{1,6})?|1(\.0{1,6})?)$")]
Timestamp = Annotated[
    str, Field(pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$")
]

EVENT_TYPES = (
    "decision.proposed",
    "decision.reviewed",
    "decision.finalized",
    "decision.notified",
    "action.requested",
    "action.executed",
    "review.evidence_viewed",
    "reviewer.enrolled",
    "credential.verified",
)
DECISION_TYPES = ("decision.proposed", "decision.reviewed", "decision.finalized", "decision.notified")
CREDENTIAL_OUTCOMES = ("verified", "failed")


def parse_timestamp(value: str) -> datetime:
    """An RFC 3339 timestamp that is also a real date and time (no 30 February)."""
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


# Best-effort guard against personal data in an event. It catches the obvious
# mistakes (a field called patient_name, an email address, an SSN or a phone
# number in free text); it cannot recognise every name, so integrations must
# still send only pseudonymous references and keyed fingerprints.
_PERSONAL_KEY_PARTS = {
    "name",
    "firstname",
    "lastname",
    "fullname",
    "surname",
    "dob",
    "birth",
    "birthdate",
    "birthday",
    "ssn",
    "address",
    "street",
    "zip",
    "zipcode",
    "postcode",
    "phone",
    "mobile",
    "email",
    "mrn",
}
_PERSONAL_KEYS = {
    "member_id",
    "memberid",
    "subscriber_id",
    "medical_record_number",
    "date_of_birth",
    "social_security",
    "social_security_number",
}
_PERSONAL_PATTERNS = (
    (re.compile(r"[^@\s]+@[^@\s]+\.[A-Za-z]{2,}"), "an email address"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "a social security number"),
    (re.compile(r"(?<!\w)\(?\d{3}\)?[-. ]\d{3}[-. ]\d{4}\b"), "a phone number"),
)


def personal_data_problem(field: str, value: str, check_name: bool = False) -> str | None:
    """Why `value` (in `field`) looks like personal data, or None. With check_name the field's
    own name is checked too (for attrs, whose names the integration chooses)."""
    if check_name and (
        field.lower() in _PERSONAL_KEYS or set(re.split(r"[_.-]", field.lower())) & _PERSONAL_KEY_PARTS
    ):
        return f"attrs.{field} looks like a personal-data field; send a keyed fingerprint in evidence instead"
    for pattern, what in _PERSONAL_PATTERNS:
        if pattern.search(value):
            return f"{field} looks like it contains {what}; events must not carry personal data"
    return None


class Actor(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["ai", "human", "system"]
    id: Ref
    role: Token | None = None
    model: Short | None = None
    model_version: Short | None = None
    model_digest: ModelDigest | None = None  # SHA-256 of the exact weights (see verdictlog.weights)

    @model_validator(mode="after")
    def _ai_has_model(self):
        if self.type == "ai" and not (self.model and self.model_version):
            raise ValueError("ai actors must name model and model_version")
        if self.model_digest is not None and self.type != "ai":
            raise ValueError("only ai actors carry a model_digest")
        return self


_B64URL = r"^[A-Za-z0-9_-]+$"
B64Key = Annotated[str, Field(min_length=1, max_length=200, pattern=_B64URL)]
B64CredentialId = Annotated[str, Field(min_length=1, max_length=1400, pattern=_B64URL)]
B64AuthData = Annotated[str, Field(min_length=1, max_length=2000, pattern=_B64URL)]
B64ClientData = Annotated[str, Field(min_length=1, max_length=3000, pattern=_B64URL)]


class Ed25519Attestation(BaseModel):
    """A reviewer's own Ed25519 signature over the event (see reviewers.py for the signing input)."""

    model_config = ConfigDict(extra="forbid")
    alg: Literal["ed25519"]
    key: Hex64
    sig: Annotated[str, Field(pattern=r"^[0-9a-f]{128}$")]


class WebAuthnAttestation(BaseModel):
    """A W3C WebAuthn (passkey) assertion whose challenge is the SHA-256 of the event's signing bytes.
    Binary fields are base64url without padding, exactly as the authenticator produced them."""

    model_config = ConfigDict(extra="forbid")
    alg: Literal["webauthn"]
    public_key: B64Key  # SPKI DER of the credential's public key
    credential_id: B64CredentialId
    authenticator_data: B64AuthData
    client_data_json: B64ClientData
    signature: B64Key


Attestation = Annotated[Ed25519Attestation | WebAuthnAttestation, Field(discriminator="alg")]
_ORIGIN = re.compile(r"^(https://[A-Za-z0-9.-]+(:\d+)?|http://localhost(:\d+)?)$")


class PolicyRef(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: Short
    version: Short


class Event(BaseModel):
    model_config = ConfigDict(extra="forbid")
    spec: Literal["verdictlog.event/v1"] = "verdictlog.event/v1"
    type: Literal[EVENT_TYPES]  # type: ignore[valid-type]
    subject: Ref
    actor: Actor
    outcome: Token | None = None
    policy: PolicyRef | None = None
    confidence: Decimal01 | None = None
    reasons: list[Short] = Field(default_factory=list, max_length=20)
    evidence: dict[Token, Hex64] = Field(default_factory=dict, max_length=20)
    duration_ms: int | None = Field(default=None, ge=0, le=7 * 24 * 3600 * 1000)
    occurred_at: Timestamp | None = None
    attrs: dict[Token, Annotated[str, Field(max_length=200)]] = Field(default_factory=dict, max_length=30)
    attestation: Attestation | None = None

    @model_validator(mode="after")
    def _shape(self):
        t = self.type
        if self.occurred_at is not None:
            try:
                parse_timestamp(self.occurred_at)
            except ValueError:
                raise ValueError("occurred_at is not a real date and time") from None
        texts = [("subject", self.subject, False), ("actor.id", self.actor.id, False)]
        texts += [(f"reasons[{i}]", r, False) for i, r in enumerate(self.reasons)]
        texts += [(k, v, True) for k, v in self.attrs.items()]
        for field, value, check_name in texts:
            problem = personal_data_problem(field, value, check_name)
            if problem:
                raise ValueError(problem)
        if t in ("decision.proposed", "decision.reviewed", "decision.finalized") and not self.outcome:
            raise ValueError(f"{t} needs an outcome")
        if t in ("decision.reviewed", "review.evidence_viewed") and self.actor.type != "human":
            raise ValueError(f"{t} must be by a human actor")
        if t == "review.evidence_viewed" and not self.evidence:
            raise ValueError("review.evidence_viewed needs at least one evidence fingerprint")
        if t == "reviewer.enrolled":
            a = self.attrs
            if "webauthn_public_key" in a:
                if a.get("webauthn_alg") not in ("-7", "-8"):
                    raise ValueError("passkey enrollment needs attrs.webauthn_alg -7 (ES256) or -8 (EdDSA)")
                if not _HEX64.match(a.get("credential_id_sha256", "")):
                    raise ValueError("passkey enrollment needs attrs.credential_id_sha256")
                if not a.get("rp_id") or not _ORIGIN.match(a.get("origin", "")):
                    raise ValueError(
                        "passkey enrollment needs attrs.rp_id and an https (or localhost) attrs.origin"
                    )
            elif not _HEX64.match(a.get("public_key", "")):
                raise ValueError(
                    "reviewer.enrolled needs attrs.public_key (64 hex, Ed25519) or a passkey "
                    "(attrs.webauthn_public_key, webauthn_alg, credential_id_sha256, rp_id, origin)"
                )
            if not a.get("role"):
                raise ValueError("reviewer.enrolled needs attrs.role")
        if t == "credential.verified":
            if self.outcome not in CREDENTIAL_OUTCOMES:
                raise ValueError(f"credential.verified outcome must be one of {list(CREDENTIAL_OUTCOMES)}")
            if not self.attrs.get("source"):
                raise ValueError("credential.verified needs attrs.source (e.g. nppes)")
            if self.attrs.get("check", "npi") not in ("npi", "state_license"):
                raise ValueError("credential.verified attrs.check must be npi or state_license")
            if self.attrs.get("check") == "state_license" and not self.attrs.get("license_state"):
                raise ValueError("a state_license check needs attrs.license_state")
        if t in ("reviewer.enrolled", "credential.verified") and self.actor.type == "ai":
            raise ValueError(f"{t} can't be recorded by an AI actor")
        if self.attestation is not None:
            if t != "decision.reviewed":
                raise ValueError("only decision.reviewed events carry a reviewer signature")
            if not self.occurred_at:
                raise ValueError("a signed review needs occurred_at")
        return self

    def payload(self) -> dict:
        return self.model_dump(mode="json", exclude_none=True, exclude_defaults=False)
