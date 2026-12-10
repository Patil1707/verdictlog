"""Event schemas and the append-only chain.

Record format (what gets hashed and signed):
    {"v": 1, "stream": name, "seq": n, "received_at": ISO-8601 UTC,
     "prev_hash": hex, "event": {"type": ..., "case": ..., ...}}
Same canonical JSON, SHA-256 and Ed25519 scheme as the Agent Ledger, so
sdk/verify.py checks these chains unchanged. No patient data goes in:
inputs and notes are stored only as SHA-256 digests.
"""
from __future__ import annotations

import json
from datetime import datetime
from typing import Annotated, Literal, Union

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.crypto import GENESIS_HASH, Signer, canonical_json, iso_utc, record_hash
from app.util import utcnow

from .models import Record

Hex64 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Ref = Annotated[str, Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._:-]+$")]
Decision = Literal["approve", "deny", "pend"]


class _Event(BaseModel):
    model_config = ConfigDict(extra="forbid")
    case: Ref


class AIRecommendation(_Event):
    type: Literal["ai_recommendation"]
    model: str = Field(max_length=80)
    model_version: str = Field(max_length=40)
    policy_id: str = Field(max_length=40)
    policy_version: str = Field(max_length=20)
    recommendation: Decision
    confidence: str = Field(pattern=r"^(0(\.\d+)?|1(\.0+)?)$")
    criteria_met: list[str] = Field(default_factory=list, max_length=20)
    inputs_sha256: Hex64


class HumanReview(_Event):
    type: Literal["human_review"]
    reviewer_ref: Ref
    reviewer_role: Literal["physician", "nurse", "pharmacist", "non_clinical"]
    decision: Decision
    seconds_spent: int = Field(ge=0, le=86400)
    notes_sha256: Hex64 | None = None


class Determination(_Event):
    type: Literal["determination"]
    decision: Decision
    decided_by: Literal["human", "auto"]
    reason_code: str = Field(max_length=40)


class MemberNotice(_Event):
    type: Literal["member_notice"]
    channel: Literal["mail", "portal", "fax", "phone"]


EventIn = Annotated[Union[AIRecommendation, HumanReview, Determination, MemberNotice], Field(discriminator="type")]
event_adapter: TypeAdapter = TypeAdapter(EventIn)


def append_event(session: Session, signer: Signer, stream: str, event: BaseModel,
                 received_at: datetime | None = None) -> Record:
    """Append one event to the stream's chain. received_at is server time unless seeding."""
    last = session.scalars(
        select(Record).where(Record.stream == stream).order_by(Record.seq.desc()).limit(1)
    ).first()
    seq = (last.seq + 1) if last else 1
    prev = last.record_hash if last else GENESIS_HASH
    when = received_at or utcnow()
    payload = event.model_dump(mode="json", exclude_none=True)
    record = {"v": 1, "stream": stream, "seq": seq, "received_at": iso_utc(when),
              "prev_hash": prev, "event": payload}
    h = record_hash(record)
    row = Record(stream=stream, seq=seq, case_ref=payload["case"], event_type=payload["type"],
                 received_at=when, record_json=canonical_json(record), record_hash=h,
                 prev_hash=prev, signature=signer.sign(h))
    session.add(row)
    session.flush()
    return row


def export_record(r: Record) -> dict:
    return {"record": json.loads(r.record_json), "hash": r.record_hash, "signature": r.signature}


def stream_records(session: Session, stream: str) -> list[Record]:
    return list(session.scalars(select(Record).where(Record.stream == stream).order_by(Record.seq)))


def count_records(session: Session, stream: str) -> int:
    return session.scalar(select(func.count()).select_from(Record).where(Record.stream == stream)) or 0
