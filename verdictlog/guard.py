"""Append-only guard: database triggers that refuse changes to sealed history.

Records, stored Merkle nodes, witness cosignatures and timestamps can only be inserted. A checkpoint can only
be inserted, except for its witness_status label. UPDATE, DELETE (and on
Postgres TRUNCATE) are refused by the database itself, so neither a bug nor a
careless query nor the application's own database user can rewrite history.

This is a second layer, not the proof. Whoever owns the database can drop
triggers. So on Postgres, run the server as a role that does not own the tables
(see `verdictlog db app-grants` and docs/HARDENING.md). If someone with owner
rights changes history anyway, the hash chain, the signatures and the outside
witness still show it.

Installed by migration 0002 (merkle_nodes by 0003, timestamps by 0004); the functions here let tests and the insider
demos remove it the way a database owner could.
"""

from __future__ import annotations

from collections.abc import Iterable

from sqlalchemy import inspect, text
from sqlalchemy.engine import Connection, Engine

# Columns of a checkpoint that make up the signed tree head; only witness_status may change.
CHECKPOINT_SEALED = ("stream_id", "tree_size", "body_json", "root_hash", "key_id", "signature", "issued_at")
INSERT_ONLY = ("records", "cosignatures", "merkle_nodes", "timestamps")
TABLES = (*INSERT_ONLY, "checkpoints")
SQLITE_TRIGGERS = tuple(f"vl_{t}_no_{op}" for t in TABLES for op in ("update", "delete"))
PG_TRIGGERS = tuple(f"vl_{t}_{kind}" for t in TABLES for kind in ("append_only", "no_truncate"))
MESSAGE = "verdictlog: sealed history is append-only"


def _sqlite_install(tables: Iterable[str]) -> list[str]:
    out = []
    for table in tables:
        if table == "checkpoints":
            cols = ", ".join(CHECKPOINT_SEALED)
            out.append(
                f"CREATE TRIGGER IF NOT EXISTS vl_checkpoints_no_update BEFORE UPDATE OF {cols} ON checkpoints "
                f"BEGIN SELECT RAISE(ABORT, '{MESSAGE} (checkpoints)'); END"
            )
            out.append(
                f"CREATE TRIGGER IF NOT EXISTS vl_checkpoints_no_delete BEFORE DELETE ON checkpoints "
                f"BEGIN SELECT RAISE(ABORT, '{MESSAGE} (checkpoints)'); END"
            )
            continue
        for op in ("update", "delete"):
            out.append(
                f"CREATE TRIGGER IF NOT EXISTS vl_{table}_no_{op} BEFORE {op.upper()} ON {table} "
                f"BEGIN SELECT RAISE(ABORT, '{MESSAGE} ({table})'); END"
            )
    return out


def _pg_install(tables: Iterable[str]) -> list[str]:
    out = [
        "CREATE OR REPLACE FUNCTION verdictlog_append_only() RETURNS trigger LANGUAGE plpgsql AS $$ "
        f"BEGIN RAISE EXCEPTION '{MESSAGE} (%)', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege'; END $$"
    ]
    for table in tables:
        changes = (
            f"UPDATE OF {', '.join(CHECKPOINT_SEALED)} OR DELETE"
            if table == "checkpoints"
            else "UPDATE OR DELETE"
        )
        out.append(f"DROP TRIGGER IF EXISTS vl_{table}_append_only ON {table}")
        out.append(
            f"CREATE TRIGGER vl_{table}_append_only BEFORE {changes} ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION verdictlog_append_only()"
        )
        out.append(f"DROP TRIGGER IF EXISTS vl_{table}_no_truncate ON {table}")
        out.append(
            f"CREATE TRIGGER vl_{table}_no_truncate BEFORE TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION verdictlog_append_only()"
        )
    return out


def install_sql(dialect: str, tables: Iterable[str] = TABLES) -> list[str]:
    tables = [t for t in TABLES if t in set(tables)]
    if dialect == "sqlite":
        return _sqlite_install(tables)
    if dialect == "postgresql":
        return _pg_install(tables)
    return []


def remove_sql(dialect: str, tables: Iterable[str] = TABLES) -> list[str]:
    tables = [t for t in TABLES if t in set(tables)]
    if dialect == "sqlite":
        return [f"DROP TRIGGER IF EXISTS vl_{t}_no_{op}" for t in tables for op in ("update", "delete")]
    if dialect == "postgresql":
        out = [
            f"DROP TRIGGER IF EXISTS vl_{t}_{kind} ON {t}"
            for t in tables
            for kind in ("append_only", "no_truncate")
        ]
        return (
            [*out, "DROP FUNCTION IF EXISTS verdictlog_append_only()"] if set(tables) == set(TABLES) else out
        )
    return []


def _existing(conn: Connection) -> set[str]:
    return set(inspect(conn).get_table_names()) & set(TABLES)


def install(conn: Connection) -> None:
    """Install the guard on every sealed table that exists (older schemas lack the newer tables)."""
    for stmt in install_sql(conn.dialect.name, _existing(conn)):
        conn.execute(text(stmt))


def remove(conn: Connection) -> None:
    """Drop the guard, as a database owner could. For tests and the insider demos."""
    for stmt in remove_sql(conn.dialect.name, _existing(conn)):
        conn.execute(text(stmt))


def is_installed(engine: Engine) -> bool | None:
    """True if every guard trigger exists, False if any is missing, None for other databases."""
    name = engine.dialect.name
    with engine.connect() as conn:
        if name == "sqlite":
            have = {r[0] for r in conn.execute(text("SELECT name FROM sqlite_master WHERE type = 'trigger'"))}
            return set(SQLITE_TRIGGERS) <= have
        if name == "postgresql":
            have = {r[0] for r in conn.execute(text("SELECT tgname FROM pg_trigger WHERE NOT tgisinternal"))}
            return set(PG_TRIGGERS) <= have
    return None


APP_TABLES_RW = ("orgs", "api_keys", "streams")


def app_grants_sql(role: str, engine: Engine | None = None) -> str:
    """SQL (run as the tables' owner) giving `role` exactly what the server needs, and no way to
    rewrite history: INSERT and SELECT on the sealed tables, plus UPDATE of witness_status only
    on checkpoints. Run the server as `role` with VL_AUTO_MIGRATE=false; run migrations as the owner."""
    if not role.replace("_", "").isalnum():
        raise ValueError("role: letters, digits and underscores only")
    tables = set(inspect(engine).get_table_names()) if engine is not None else None
    lines = [
        "-- Verdictlog: least-privilege role for the server process. Run as the owner of the tables.",
        f"-- CREATE ROLE {role} LOGIN PASSWORD '...';   -- if it doesn't exist yet",
        f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {role};",
        f"GRANT USAGE ON SCHEMA public TO {role};",
        f"GRANT SELECT, INSERT ON records, merkle_nodes, checkpoints, cosignatures, timestamps TO {role};",
        f"GRANT UPDATE (witness_status) ON checkpoints TO {role};",
        f"GRANT SELECT, INSERT, UPDATE ON {', '.join(APP_TABLES_RW)} TO {role};",
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON rate_counters TO {role};",
        f"GRANT SELECT ON verdictlog_alembic_version TO {role};",
        f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {role};",
    ]
    if tables is not None and "verdictlog_alembic_version" not in tables:
        lines.insert(2, "-- note: run `verdictlog db upgrade` as the owner first, so every table exists")
    return "\n".join(lines) + "\n"
