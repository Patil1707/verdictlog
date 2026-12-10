from __future__ import annotations

from datetime import date, datetime

from sqlalchemy import Date, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base
from .util import utcnow


class Agent(Base):
    __tablename__ = "agents"

    id: Mapped[int] = mapped_column(primary_key=True)
    slug: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(80))
    owner_handle: Mapped[str] = mapped_column(String(80))
    description: Mapped[str] = mapped_column(String(500), default="")
    api_key_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    starting_capital: Mapped[float] = mapped_column(Float)
    benchmark_start: Mapped[float | None] = mapped_column(Float, nullable=True)
    is_public: Mapped[bool] = mapped_column(default=True)
    # True only if the page was public from the moment the agent was created.
    public_from_start: Mapped[bool] = mapped_column(default=True)
    made_public_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Decision(Base):
    """One append-only, hash-chained ledger record. Never updated or deleted."""

    __tablename__ = "decisions"
    __table_args__ = (
        UniqueConstraint("agent_id", "seq", name="uq_decision_seq"),
        UniqueConstraint("agent_id", "idempotency_key", name="uq_decision_idem"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    agent_id: Mapped[int] = mapped_column(ForeignKey("agents.id"), index=True)
    seq: Mapped[int] = mapped_column(Integer)
    received_at: Mapped[datetime] = mapped_column(DateTime)
    # Exact canonical JSON that was hashed. The verifiable source of truth.
    record_json: Mapped[str] = mapped_column(Text)
    record_hash: Mapped[str] = mapped_column(String(64))
    prev_hash: Mapped[str] = mapped_column(String(64))
    signature: Mapped[str] = mapped_column(String(128))
    # Copies of fields inside record_json, for querying and scoring.
    instrument: Mapped[str | None] = mapped_column(String(30), nullable=True)
    action: Mapped[str] = mapped_column(String(10))
    quantity: Mapped[float | None] = mapped_column(Float, nullable=True)
    notional_usd: Mapped[float | None] = mapped_column(Float, nullable=True)
    model: Mapped[str] = mapped_column(String(120))
    strategy_version: Mapped[str] = mapped_column(String(60))
    # Private: only its SHA-256 is in the public record.
    reasoning: Mapped[str | None] = mapped_column(Text, nullable=True)
    idempotency_key: Mapped[str | None] = mapped_column(String(100), nullable=True)


class Fill(Base):
    """Modelled execution of a buy/sell decision (or its rejection)."""

    __tablename__ = "fills"

    id: Mapped[int] = mapped_column(primary_key=True)
    decision_id: Mapped[int] = mapped_column(ForeignKey("decisions.id"), unique=True)
    agent_id: Mapped[int] = mapped_column(ForeignKey("agents.id"), index=True)
    seq: Mapped[int] = mapped_column(Integer)
    instrument: Mapped[str | None] = mapped_column(String(30), nullable=True)
    side: Mapped[str] = mapped_column(String(10))
    status: Mapped[str] = mapped_column(String(20))  # filled | rejected
    reason: Mapped[str] = mapped_column(String(200), default="")
    filled_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    market_price: Mapped[float | None] = mapped_column(Float, nullable=True)
    fill_price: Mapped[float | None] = mapped_column(Float, nullable=True)
    quantity: Mapped[float | None] = mapped_column(Float, nullable=True)
    notional: Mapped[float] = mapped_column(Float, default=0.0)
    commission: Mapped[float] = mapped_column(Float, default=0.0)
    # Dollar cost of spread + slippage versus the market price.
    friction: Mapped[float] = mapped_column(Float, default=0.0)


class Snapshot(Base):
    """End-of-day (or provisional intraday) portfolio mark."""

    __tablename__ = "snapshots"
    __table_args__ = (UniqueConstraint("agent_id", "day", name="uq_snapshot_day"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    agent_id: Mapped[int] = mapped_column(ForeignKey("agents.id"), index=True)
    day: Mapped[date] = mapped_column(Date)
    equity: Mapped[float] = mapped_column(Float)
    benchmark_price: Mapped[float | None] = mapped_column(Float, nullable=True)
    provisional: Mapped[bool] = mapped_column(default=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class WaitlistEntry(Base):
    __tablename__ = "waitlist"

    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(254))
    variant: Mapped[str] = mapped_column(String(20), index=True)
    note: Mapped[str] = mapped_column(String(500), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
