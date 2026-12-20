"""stored Merkle nodes

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-19

Hashes of perfect Merkle subtrees (level 1 and up), so roots and proofs read
O(log n) rows instead of every record. Existing streams are filled in here,
streaming each stream's leaves in order. The table joins the append-only guard.
"""
from alembic import op
import sqlalchemy as sa

from verdictlog import guard, merkle

revision = '0003'
down_revision = '0002'
branch_labels = None
depends_on = None

BATCH = 5000


def upgrade() -> None:
    op.create_table('merkle_nodes',
    sa.Column('stream_id', sa.Integer(), nullable=False),
    sa.Column('level', sa.Integer(), nullable=False),
    sa.Column('idx', sa.BigInteger(), nullable=False),
    sa.Column('hash', sa.String(length=64), nullable=False),
    sa.ForeignKeyConstraint(['stream_id'], ['streams.id'], ),
    sa.PrimaryKeyConstraint('stream_id', 'level', 'idx')
    )
    conn = op.get_bind()
    nodes = sa.table(
        'merkle_nodes',
        sa.column('stream_id', sa.Integer),
        sa.column('level', sa.Integer),
        sa.column('idx', sa.BigInteger),
        sa.column('hash', sa.String),
    )
    for (stream_id,) in conn.execute(sa.text('SELECT id FROM streams ORDER BY id')).all():
        front: list = []
        pending: list[dict] = []
        after = 0
        while True:
            leaves = conn.execute(
                sa.text(
                    'SELECT seq, leaf_hash FROM records WHERE stream_id = :s AND seq > :a '
                    'ORDER BY seq LIMIT :n'
                ),
                {'s': stream_id, 'a': after, 'n': BATCH},
            ).all()
            for seq, leaf in leaves:
                if seq != after + 1:
                    raise RuntimeError(f'stream {stream_id}: record {after + 1} is missing')
                after = seq
                for level, idx, h in merkle.extend(front, bytes.fromhex(leaf)):
                    pending.append({'stream_id': stream_id, 'level': level, 'idx': idx, 'hash': h.hex()})
            if pending:
                op.bulk_insert(nodes, pending)
                pending = []
            if len(leaves) < BATCH:
                break
    guard.install(conn)


def downgrade() -> None:
    conn = op.get_bind()
    for stmt in guard.remove_sql(conn.dialect.name, tables=('merkle_nodes',)):
        conn.execute(sa.text(stmt))
    op.drop_table('merkle_nodes')
