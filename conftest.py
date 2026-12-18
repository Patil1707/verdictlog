"""Shared pytest setup.

Every test gets fresh databases, and each app or helper opens its own connection
pool. Close those pools when the test ends; otherwise a Postgres run exhausts the
server's connection limit (max_connections) partway through the suite.
"""

import pytest

import verdictlog.db as _db

_made = []
_make_engine = _db.make_engine


def _tracked_make_engine(url):
    engine = _make_engine(url)
    _made.append(engine)
    return engine


# Patched before any test module (or verdictlog.api / verdictlog.witness) imports it.
_db.make_engine = _tracked_make_engine


@pytest.fixture(autouse=True)
def _close_connection_pools():
    yield
    while _made:
        _made.pop().dispose()
