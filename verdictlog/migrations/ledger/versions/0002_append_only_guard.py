"""append-only guard on sealed history

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-11

Database triggers that refuse UPDATE and DELETE (and TRUNCATE on Postgres)
of records and cosignatures, and of a checkpoint's signed columns. See
verdictlog/guard.py.
"""
from alembic import op

from verdictlog import guard

revision = '0002'
down_revision = '0001'
branch_labels = None
depends_on = None


def upgrade() -> None:
    guard.install(op.get_bind())


def downgrade() -> None:
    guard.remove(op.get_bind())
