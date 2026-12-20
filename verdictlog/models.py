from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, BigInteger, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class Org(Base):
    __tablename__ = "orgs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    slug: Mapped[str] = mapped_column(String(64), unique=True)
    name: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(DateTime)


class ApiKey(Base):
    __tablename__ = "api_keys"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(ForeignKey("orgs.id"), index=True)
    prefix: Mapped[str] = mapped_column(String(16), unique=True)
    secret_hash: Mapped[str] = mapped_column(String(64))
    scopes: Mapped[list] = mapped_column(JSON)
    label: Mapped[str] = mapped_column(String(100), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class Stream(Base):
    __tablename__ = "streams"
    __table_args__ = (UniqueConstraint("org_id", "name"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(ForeignKey("orgs.id"), index=True)
    name: Mapped[str] = mapped_column(String(64))
    profile: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime)
    head_seq: Mapped[int] = mapped_column(BigInteger, default=0)
    head_hash: Mapped[str] = mapped_column(String(64))


class Record(Base):
    """One entry. entry_json holds the exact canonical bytes that were hashed and signed."""

    __tablename__ = "records"
    __table_args__ = (UniqueConstraint("stream_id", "seq"), UniqueConstraint("stream_id", "idempotency_key"))
    id: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True)
    stream_id: Mapped[int] = mapped_column(ForeignKey("streams.id"), index=True)
    seq: Mapped[int] = mapped_column(BigInteger)
    subject: Mapped[str] = mapped_column(String(128), index=True)
    event_type: Mapped[str] = mapped_column(String(32))
    received_at: Mapped[datetime] = mapped_column(DateTime)
    idempotency_key: Mapped[str | None] = mapped_column(String(128), nullable=True)
    request_digest: Mapped[str] = mapped_column(String(64))
    entry_json: Mapped[str] = mapped_column(Text)
    entry_hash: Mapped[str] = mapped_column(String(64))
    leaf_hash: Mapped[str] = mapped_column(String(64))
    key_id: Mapped[str] = mapped_column(String(16))
    signature: Mapped[str] = mapped_column(String(128))


class MerkleNode(Base):
    """The hash of a perfect Merkle subtree, level 1 and up: level L, index j covers records
    j * 2^L + 1 .. (j + 1) * 2^L. Level 0 is records.leaf_hash. Written once, when the subtree's last
    record is appended, so roots and proofs read O(log n) rows instead of every record. Derived from
    the records: the self-check recomputes every node and reports any that differ."""

    __tablename__ = "merkle_nodes"
    stream_id: Mapped[int] = mapped_column(ForeignKey("streams.id"), primary_key=True)
    level: Mapped[int] = mapped_column(Integer, primary_key=True)
    idx: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    hash: Mapped[str] = mapped_column(String(64))


class Checkpoint(Base):
    """A signed tree head: the Merkle root over records 1..tree_size."""

    __tablename__ = "checkpoints"
    __table_args__ = (UniqueConstraint("stream_id", "tree_size"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    stream_id: Mapped[int] = mapped_column(ForeignKey("streams.id"), index=True)
    tree_size: Mapped[int] = mapped_column(BigInteger)
    body_json: Mapped[str] = mapped_column(Text)
    root_hash: Mapped[str] = mapped_column(String(64))
    key_id: Mapped[str] = mapped_column(String(16))
    signature: Mapped[str] = mapped_column(String(128))
    issued_at: Mapped[datetime] = mapped_column(DateTime)
    witness_status: Mapped[str] = mapped_column(String(32), default="none")


class Cosignature(Base):
    """An outside witness's signature over a checkpoint."""

    __tablename__ = "cosignatures"
    __table_args__ = (UniqueConstraint("checkpoint_id", "witness_key_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    checkpoint_id: Mapped[int] = mapped_column(ForeignKey("checkpoints.id"), index=True)
    witness_key_id: Mapped[str] = mapped_column(String(16))
    witness_url: Mapped[str] = mapped_column(String(300))
    body_json: Mapped[str] = mapped_column(Text)
    signature: Mapped[str] = mapped_column(String(128))
    received_at: Mapped[datetime] = mapped_column(DateTime)


class Timestamp(Base):
    """An RFC 3161 timestamp token over a checkpoint, from an outside timestamp authority."""

    __tablename__ = "timestamps"
    __table_args__ = (UniqueConstraint("checkpoint_id", "tsa_url"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    checkpoint_id: Mapped[int] = mapped_column(ForeignKey("checkpoints.id"), index=True)
    tsa_url: Mapped[str] = mapped_column(String(300))
    token: Mapped[str] = mapped_column(Text)  # base64 DER TimeStampResp, exactly as the TSA sent it
    gen_time: Mapped[datetime] = mapped_column(DateTime)
    received_at: Mapped[datetime] = mapped_column(DateTime)


class RateCounter(Base):
    """Requests per API key per minute, shared by every server process using this database."""

    __tablename__ = "rate_counters"
    key_prefix: Mapped[str] = mapped_column(String(12), primary_key=True)
    window: Mapped[int] = mapped_column(BigInteger, primary_key=True)  # unix minute
    count: Mapped[int] = mapped_column(Integer, default=0)
