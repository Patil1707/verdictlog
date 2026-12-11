"""Alembic environment. Verdictlog drives Alembic from code (verdictlog/migrate.py),
which passes the target and an open connection through config.attributes."""
from alembic import context

config = context.config
target = config.attributes["verdictlog_target"]
connection = config.attributes["connection"]

context.configure(
    connection=connection,
    target_metadata=target.metadata(),
    version_table=target.version_table,
    render_as_batch=True,          # SQLite needs batch mode to alter tables
    compare_type=True,
)
with context.begin_transaction():
    context.run_migrations()
