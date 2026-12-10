"""Market data. The test version supports crypto via Coinbase's free public API."""
from __future__ import annotations

import logging
from datetime import date, datetime, time, timedelta, timezone
from typing import Protocol

import httpx

log = logging.getLogger(__name__)


class PriceProvider(Protocol):
    def first_trade_open(self, product: str, start: datetime) -> tuple[datetime, float] | None:
        """Open of the first 1-minute candle at or after `start` (within 10 minutes)."""

    def daily_close(self, product: str, day: date) -> float | None:
        """Close of a completed UTC day."""

    def spot(self, product: str) -> float | None:
        """Latest trade price."""


def _iso(dt: datetime) -> str:
    return dt.replace(tzinfo=timezone.utc).isoformat()


class CoinbasePrices:
    BASE = "https://api.exchange.coinbase.com"

    def __init__(self, client: httpx.Client | None = None):
        self.client = client or httpx.Client(
            base_url=self.BASE, timeout=10.0, headers={"User-Agent": "agent-ledger/0.1"}
        )
        self._closes: dict[tuple[str, date], float] = {}

    def _candles(self, product: str, granularity: int, start: datetime, end: datetime) -> list[list]:
        r = self.client.get(
            f"/products/{product}/candles",
            params={"granularity": granularity, "start": _iso(start), "end": _iso(end)},
        )
        if r.status_code in (400, 404):
            log.warning("no candles for %s: %s %s", product, r.status_code, r.text[:200])
            return []
        r.raise_for_status()
        # Rows: [time, low, high, open, close, volume], newest first.
        return sorted(r.json(), key=lambda row: row[0])

    def first_trade_open(self, product: str, start: datetime) -> tuple[datetime, float] | None:
        for row in self._candles(product, 60, start, start + timedelta(minutes=10)):
            t = datetime.fromtimestamp(row[0], tz=timezone.utc).replace(tzinfo=None)
            if t >= start:
                return t, float(row[3])
        return None

    def daily_close(self, product: str, day: date) -> float | None:
        key = (product, day)
        if key in self._closes:
            return self._closes[key]
        start = datetime.combine(day, time())
        for row in self._candles(product, 86400, start, start + timedelta(days=1)):
            if datetime.fromtimestamp(row[0], tz=timezone.utc).date() == day:
                self._closes[key] = float(row[4])
                return self._closes[key]
        return None

    def spot(self, product: str) -> float | None:
        r = self.client.get(f"/products/{product}/ticker")
        if r.status_code in (400, 404):
            return None
        r.raise_for_status()
        return float(r.json()["price"])
