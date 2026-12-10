"""The decision-event spec (v1).

One generic event shape covers any AI-assisted decision; industry profiles
(see profiles.py) add allowed values and compliance rules on top.

Never put personal data in an event. `subject` must be a pseudonymous case
reference, and anything sensitive goes in `evidence` as a keyed fingerprint
(HMAC-SHA256 made by the SDK with a secret only the customer holds).
"""
from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Hex64 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Ref = Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._:/@-]+$")]
Short = Annotated[str, Field(min_length=1, max_length=80)]
Token = Annotated[str, Field(min_length=1, max_length=40, pattern=r"^[a-z0-9_.-]+$")]
Decimal01 = Annotated[str, Field(pattern=r"^(0(\.\d{1,6})?|1(\.0{1,6})?)$")]
Timestamp = Annotated[str, Field(pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$")]

EVENT_TYPES = ("decision.proposed", "decision.reviewed", "decision.finalized", "decision.notified",
               "action.requested", "action.executed")


class Actor(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["ai", "human", "system"]
    id: Ref
    role: Token | None = None
    model: Short | None = None
    model_version: Short | None = None

    @model_validator(mode="after")
    def _ai_has_model(self):
        if self.type == "ai" and not (self.model and self.model_version):
            raise ValueError("ai actors must name model and model_version")
        return self


class PolicyRef(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: Short
    version: Short


class Event(BaseModel):
    model_config = ConfigDict(extra="forbid")
    spec: Literal["proofledger.event/v1"] = "proofledger.event/v1"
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

    @model_validator(mode="after")
    def _shape(self):
        if self.type in ("decision.proposed", "decision.reviewed", "decision.finalized") and not self.outcome:
            raise ValueError(f"{self.type} needs an outcome")
        if self.type == "decision.reviewed" and self.actor.type != "human":
            raise ValueError("decision.reviewed must be by a human actor")
        return self

    def payload(self) -> dict:
        return self.model_dump(mode="json", exclude_none=True, exclude_defaults=False)
