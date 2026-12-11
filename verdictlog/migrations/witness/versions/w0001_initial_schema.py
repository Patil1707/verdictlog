"""initial schema

Revision ID: w0001
Revises: (none)
Create Date: 2026-12-11

The schema of Verdictlog 0.1. Databases created before migrations existed
are stamped at this revision (see verdictlog/migrate.py).
"""
from alembic import op
import sqlalchemy as sa


revision = 'w0001'
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('evidence',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('origin', sa.String(length=300), nullable=False),
    sa.Column('kind', sa.String(length=20), nullable=False),
    sa.Column('checkpoint_hash', sa.String(length=64), nullable=False),
    sa.Column('checkpoint_json', sa.Text(), nullable=False),
    sa.Column('known_json', sa.Text(), nullable=False),
    sa.Column('recorded_at', sa.DateTime(), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('origin', 'checkpoint_hash')
    )
    op.create_table('witnessed_logs',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('origin', sa.String(length=300), nullable=False),
    sa.Column('tree_size', sa.Integer(), nullable=False),
    sa.Column('root_hash', sa.String(length=64), nullable=False),
    sa.Column('checkpoint_json', sa.Text(), nullable=False),
    sa.Column('cosignature_json', sa.Text(), nullable=False),
    sa.Column('updated_at', sa.DateTime(), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('origin')
    )


def downgrade() -> None:
    op.drop_table('witnessed_logs')
    op.drop_table('evidence')
