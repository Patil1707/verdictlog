"""Test databases: SQLite files by default, or a fresh Postgres database per test.

Set VL_TEST_POSTGRES_URL (e.g. postgresql+psycopg://pl:pltest@127.0.0.1:55432/postgres)
to run the suite against Postgres.
"""

import os
import uuid

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

PG = os.environ.get("VL_TEST_POSTGRES_URL")


def db_url(tmp_path, name: str = "pl") -> str:
    if not PG:
        return f"sqlite:///{(tmp_path / f'{name}.db').as_posix()}"
    dbname = f"pltest_{name}_{uuid.uuid4().hex[:12]}"
    admin = create_engine(PG, isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text(f'CREATE DATABASE "{dbname}"'))
    admin.dispose()
    return make_url(PG).set(database=dbname).render_as_string(hide_password=False)
