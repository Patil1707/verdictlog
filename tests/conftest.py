from __future__ import annotations

import sys
from datetime import date, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "sdk"))

from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402


class FakePrices:
    """Deterministic prices: a flat price per product unless overridden."""

    def __init__(self, base: dict[str, float] | None = None):
        self.base = base or {"BTC-USD": 50_000.0, "ETH-USD": 3_000.0}
        self.minute: dict[tuple[str, datetime], float] = {}
        self.closes: dict[tuple[str, date], float] = {}
        self.spots: dict[str, float] = {}

    def first_trade_open(self, product, start):
        if product not in self.base:
            return None
        return start, self.minute.get((product, start), self.base[product])

    def daily_close(self, product, day):
        if product not in self.base:
            return None
        return self.closes.get((product, day), self.base[product])

    def spot(self, product):
        if product not in self.base:
            return None
        return self.spots.get(product, self.base[product])


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(
        database_url=f"sqlite:///{tmp_path / 'test.db'}",
        signing_key_path=str(tmp_path / "key.pem"),
        base_url="http://testserver",
        admin_token="secret",
        commission_bps=10, half_spread_bps=2, slippage_bps=5,
    )


@pytest.fixture
def prices() -> FakePrices:
    return FakePrices()


@pytest.fixture
def app(settings, prices):
    return create_app(settings, prices)


@pytest.fixture
def client(app):
    with TestClient(app) as c:
        yield c
