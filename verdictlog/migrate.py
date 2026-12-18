"""Database schema management with Alembic.

The ledger and the witness each have their own migration history and their
own version table, so they can even share one database.

    ensure_schema(engine, LEDGER)      # on start-up: create, adopt or upgrade
    verdictlog db upgrade              # the same, from the command line
    verdictlog db current              # show the revision a database is at

Databases created by Verdictlog 0.1 before migrations existed (tables but no
version table) are adopted: stamped at the baseline revision, then upgraded.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import inspect
from sqlalchemy.engine import Engine

_HERE = Path(__file__).parent / "migrations"


@dataclass(frozen=True)
class Target:
    name: str
    script_location: str
    version_table: str
    baseline: str  # the revision that matches a pre-migration (0.1) database
    sentinel_table: str  # a table that exists in every pre-migration database
    metadata: Callable  # returns the SQLAlchemy MetaData the migrations must produce


def _ledger_metadata():
    from .models import Base

    return Base.metadata


def _witness_metadata():
    from .witness import WBase

    return WBase.metadata


LEDGER = Target(
    "ledger", str(_HERE / "ledger"), "verdictlog_alembic_version", "0001", "orgs", _ledger_metadata
)
WITNESS = Target(
    "witness",
    str(_HERE / "witness"),
    "verdictlog_witness_alembic_version",
    "w0001",
    "witnessed_logs",
    _witness_metadata,
)
TARGETS = {"ledger": LEDGER, "witness": WITNESS}


class SchemaOutOfDate(RuntimeError):
    pass


def _config(target: Target, connection=None) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", target.script_location)
    cfg.attributes["verdictlog_target"] = target
    if connection is not None:
        cfg.attributes["connection"] = connection
    return cfg


def head(target: Target) -> str:
    current_head = ScriptDirectory.from_config(_config(target)).get_current_head()
    if current_head is None:  # pragma: no cover - the package always ships its migrations
        raise RuntimeError(f"no migrations found in {target.script_location}")
    return current_head


def current(engine: Engine, target: Target) -> str | None:
    with engine.connect() as conn:
        return MigrationContext.configure(
            conn, opts={"version_table": target.version_table}
        ).get_current_revision()


def _run(engine: Engine, target: Target, fn, *args) -> None:
    with engine.begin() as conn:
        fn(_config(target, conn), *args)


def upgrade(engine: Engine, target: Target, revision: str = "head") -> None:
    _run(engine, target, command.upgrade, revision)


def stamp(engine: Engine, target: Target, revision: str) -> None:
    _run(engine, target, command.stamp, revision)


def ensure_schema(engine: Engine, target: Target, auto_upgrade: bool = True) -> str:
    """Bring a database to the latest schema. Returns what was done:
    'created', 'adopted', 'upgraded' or 'current'. With auto_upgrade=False an
    out-of-date database raises SchemaOutOfDate instead of being changed."""
    have = current(engine, target)
    latest = head(target)
    if have == latest:
        return "current"
    tables = set(inspect(engine).get_table_names())
    if have is None and target.sentinel_table in tables:
        if not auto_upgrade:
            raise SchemaOutOfDate(f"{target.name} database predates migrations; run `verdictlog db upgrade`")
        stamp(engine, target, target.baseline)
        upgrade(engine, target)
        return "adopted"
    if have is not None and not auto_upgrade:
        raise SchemaOutOfDate(
            f"{target.name} database is at {have}, code expects {latest}; "
            "back it up, then run `verdictlog db upgrade`"
        )
    upgrade(engine, target)
    return "created" if have is None else "upgraded"


def revision(
    engine: Engine, target: Target, message: str, autogenerate: bool = True, rev_id: str | None = None
):
    """For contributors: write a new migration script by comparing models with a database at head."""
    _run(
        engine,
        target,
        lambda cfg: command.revision(cfg, message=message, autogenerate=autogenerate, rev_id=rev_id),
    )
