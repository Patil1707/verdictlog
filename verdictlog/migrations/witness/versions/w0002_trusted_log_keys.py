"""log keys learned through signed key changes

Revision ID: w0002
Revises: w0001
Create Date: 2026-12-11

A witness trusts a new log key only when the log's signed key-change
statements lead to it from a key it already trusts. Learned keys are kept here.
"""
from alembic import op
import sqlalchemy as sa


revision = 'w0002'
down_revision = 'w0001'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('trusted_log_keys',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('key_id', sa.String(length=16), nullable=False),
    sa.Column('public_key', sa.String(length=64), nullable=False),
    sa.Column('rotation_json', sa.Text(), nullable=False),
    sa.Column('added_at', sa.DateTime(), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('key_id')
    )


def downgrade() -> None:
    op.drop_table('trusted_log_keys')
