"""RFC 3161 timestamps on checkpoints

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-19

Tokens from outside timestamp authorities over each checkpoint's hash. The
table is insert-only and joins the append-only guard.
"""
from alembic import op
import sqlalchemy as sa

from verdictlog import guard

revision = '0004'
down_revision = '0003'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('timestamps',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('checkpoint_id', sa.Integer(), nullable=False),
    sa.Column('tsa_url', sa.String(length=300), nullable=False),
    sa.Column('token', sa.Text(), nullable=False),
    sa.Column('gen_time', sa.DateTime(), nullable=False),
    sa.Column('received_at', sa.DateTime(), nullable=False),
    sa.ForeignKeyConstraint(['checkpoint_id'], ['checkpoints.id'], ),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('checkpoint_id', 'tsa_url')
    )
    op.create_index(op.f('ix_timestamps_checkpoint_id'), 'timestamps', ['checkpoint_id'], unique=False)
    guard.install(op.get_bind())


def downgrade() -> None:
    conn = op.get_bind()
    for stmt in guard.remove_sql(conn.dialect.name, tables=('timestamps',)):
        conn.execute(sa.text(stmt))
    op.drop_index(op.f('ix_timestamps_checkpoint_id'), table_name='timestamps')
    op.drop_table('timestamps')
