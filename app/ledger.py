from __future__ import annotations

import json
from decimal import Decimal
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .crypto import GENESIS_HASH, Signer, canonical_json, iso_utc, record_hash, sha256_hex
from .models import Agent, Decision
from .util import utcnow

INSTRUMENT_PATTERN = r"^[A-Z0-9]{2,10}-USD$"


class DecisionIn(BaseModel):
    """A trading decision, logged before the agent places the order."""

    model_config = ConfigDict(extra="forbid")

    action: Literal["buy", "sell", "hold"]
    instrument: str | None = Field(default=None, pattern=INSTRUMENT_PATTERN, description="e.g. BTC-USD")
    quantity: float | None = Field(default=None, gt=0, description="Units of the asset")
    notional_usd: float | None = Field(default=None, gt=0, description="Dollar amount (buy only)")
    model: str = Field(min_length=1, max_length=120, description="e.g. claude-opus-5-5")
    strategy_version: str = Field(min_length=1, max_length=60)
    prompt_hash: str | None = Field(default=None, max_length=128)
    confidence: float | None = Field(default=None, ge=0, le=1)
    horizon: str | None = Field(default=None, max_length=30)
    reasoning: str | None = Field(default=None, max_length=8000)
    client_time: str | None = Field(default=None, max_length=40)

    @model_validator(mode="after")
    def _check_size(self) -> "DecisionIn":
        if self.action in ("buy", "sell"):
            if self.instrument is None:
                raise ValueError("instrument is required for buy and sell")
            if (self.quantity is None) == (self.notional_usd is None):
                raise ValueError("give exactly one of quantity or notional_usd")
            if self.action == "sell" and self.notional_usd is not None:
                raise ValueError("sell orders must use quantity")
        elif self.quantity is not None or self.notional_usd is not None:
            raise ValueError("hold decisions take no quantity or notional_usd")
        return self


def _num(x: float | None) -> str | None:
    if x is None:
        return None
    return format(Decimal(repr(float(x))).normalize(), "f")


def decision_payload(d: DecisionIn) -> dict:
    payload = {
        "action": d.action,
        "instrument": d.instrument,
        "quantity": _num(d.quantity),
        "notional_usd": _num(d.notional_usd),
        "model": d.model,
        "strategy_version": d.strategy_version,
        "prompt_hash": d.prompt_hash,
        "confidence": _num(d.confidence),
        "horizon": d.horizon,
        "client_time": d.client_time,
        "reasoning_sha256": sha256_hex(d.reasoning) if d.reasoning else None,
    }
    return {k: v for k, v in payload.items() if v is not None}


def _by_idempotency(session: Session, agent: Agent, key: str) -> Decision | None:
    return session.scalar(
        select(Decision).where(Decision.agent_id == agent.id, Decision.idempotency_key == key)
    )


def append_decision(
    session: Session,
    signer: Signer,
    agent: Agent,
    d: DecisionIn,
    idempotency_key: str | None = None,
) -> tuple[Decision, bool]:
    """Append a decision to the agent's chain. Returns (row, created)."""
    if idempotency_key:
        existing = _by_idempotency(session, agent, idempotency_key)
        if existing:
            return existing, False

    payload = decision_payload(d)
    for _ in range(5):
        last = session.scalar(
            select(Decision).where(Decision.agent_id == agent.id).order_by(Decision.seq.desc()).limit(1)
        )
        seq = last.seq + 1 if last else 1
        prev = last.record_hash if last else GENESIS_HASH
        received = utcnow()
        record = {
            "v": 1,
            "agent": agent.slug,
            "seq": seq,
            "received_at": iso_utc(received),
            "prev_hash": prev,
            "decision": payload,
        }
        h = record_hash(record)
        row = Decision(
            agent_id=agent.id,
            seq=seq,
            received_at=received,
            record_json=canonical_json(record),
            record_hash=h,
            prev_hash=prev,
            signature=signer.sign(h),
            instrument=d.instrument,
            action=d.action,
            quantity=d.quantity,
            notional_usd=d.notional_usd,
            model=d.model,
            strategy_version=d.strategy_version,
            reasoning=d.reasoning,
            idempotency_key=idempotency_key,
        )
        session.add(row)
        try:
            session.commit()
            return row, True
        except IntegrityError:
            # Another request took this seq (or this idempotency key) first.
            session.rollback()
            if idempotency_key:
                existing = _by_idempotency(session, agent, idempotency_key)
                if existing:
                    return existing, False
    raise RuntimeError("could not append decision after 5 attempts")


def export_record(d: Decision) -> dict:
    return {"record": json.loads(d.record_json), "hash": d.record_hash, "signature": d.signature}
