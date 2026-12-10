from datetime import datetime, timedelta

import pytest

from app.ledger import DecisionIn, append_decision
from app.models import Agent, Fill, Snapshot
from app.scoring import CostModel, compute_scorecard, fill_pending, next_minute, update_snapshots

COSTS = CostModel(commission_bps=10, half_spread_bps=2, slippage_bps=5)


def setup_agent(s, created_at):
    agent = Agent(slug="bot", name="Bot", owner_handle="@me", api_key_hash="y" * 64,
                  starting_capital=10_000, benchmark_start=50_000, created_at=created_at)
    s.add(agent)
    s.commit()
    return agent


def log(s, app, agent, **kw):
    row, _ = append_decision(s, app.state.signer, agent, DecisionIn(model="m", strategy_version="v1", **kw))
    return row


def test_buy_then_sell_fills_at_next_minute_with_costs(app, prices):
    with app.state.SessionLocal() as s:
        buy = log(s, app, setup_agent(s, datetime(2026, 1, 1)), action="buy", instrument="BTC-USD", notional_usd=1000)
        agent = s.get(Agent, buy.agent_id)
        start = next_minute(buy.received_at)
        prices.minute[("BTC-USD", start)] = 40_000.0

        # Candle not closed yet: nothing fills.
        assert fill_pending(s, prices, agent, COSTS, start + timedelta(seconds=30)) == 0
        assert fill_pending(s, prices, agent, COSTS, start + timedelta(minutes=2)) == 1
        f = s.query(Fill).one()
        assert f.status == "filled" and f.filled_at == start
        assert f.fill_price == pytest.approx(40_000 * 1.0007)
        assert f.quantity * f.fill_price == pytest.approx(1000)
        assert f.commission == pytest.approx(1.0)

        sell = log(s, app, agent, action="sell", instrument="BTC-USD", quantity=f.quantity)
        prices.minute[("BTC-USD", next_minute(sell.received_at))] = 44_000.0
        fill_pending(s, prices, agent, COSTS, next_minute(sell.received_at) + timedelta(minutes=2))
        sf = s.query(Fill).filter_by(side="sell").one()
        assert sf.fill_price == pytest.approx(44_000 * 0.9993)


def test_rejects_buy_without_cash_and_sell_without_position(app, prices):
    with app.state.SessionLocal() as s:
        agent = setup_agent(s, datetime(2026, 1, 1))
        big = log(s, app, agent, action="buy", instrument="BTC-USD", notional_usd=20_000)
        sell = log(s, app, agent, action="sell", instrument="ETH-USD", quantity=1)
        fill_pending(s, prices, agent, COSTS, sell.received_at + timedelta(minutes=3))
        reasons = {f.seq: f.reason for f in s.query(Fill)}
    assert reasons == {big.seq: "insufficient_cash", sell.seq: "insufficient_position"}


def test_unknown_instrument_waits_then_rejects(app, prices):
    with app.state.SessionLocal() as s:
        agent = setup_agent(s, datetime(2026, 1, 1))
        d = log(s, app, agent, action="buy", instrument="NOPE-USD", quantity=1)
        assert fill_pending(s, prices, agent, COSTS, d.received_at + timedelta(minutes=5)) == 0
        assert fill_pending(s, prices, agent, COSTS, d.received_at + timedelta(minutes=40)) == 1
        assert s.query(Fill).one().reason == "no_market_data"


def test_snapshots_and_scorecard(app, prices, settings):
    with app.state.SessionLocal() as s:
        agent = setup_agent(s, datetime(2026, 1, 1))
        d = log(s, app, agent, action="buy", instrument="BTC-USD", notional_usd=5_000)
        # Pretend the agent was created and traded on Jan 1.
        d.received_at = datetime(2026, 1, 1, 10, 0, 30)
        s.commit()
        prices.minute[("BTC-USD", datetime(2026, 1, 1, 10, 1))] = 50_000.0
        now = datetime(2026, 1, 3, 12, 0)
        fill_pending(s, prices, agent, COSTS, now)
        prices.closes[("BTC-USD", datetime(2026, 1, 1).date())] = 50_000.0
        prices.closes[("BTC-USD", datetime(2026, 1, 2).date())] = 55_000.0
        prices.spots["BTC-USD"] = 60_000.0
        update_snapshots(s, prices, agent, "BTC-USD", now)
        snaps = s.query(Snapshot).order_by(Snapshot.day).all()
        assert [x.provisional for x in snaps] == [False, False, True]
        card = compute_scorecard(agent, [d], s.query(Fill).all(), snaps, settings, now)

    # About 0.1 BTC bought at ~50,035 incl. costs; worth 6,000 at 60,000.
    qty = 5_000 / (50_000 * 1.0007)
    expected = 10_000 - 5_000 - 5.0 + qty * 60_000
    assert card["equity"] == pytest.approx(expected)
    assert card["benchmark_return"] == pytest.approx(0.2)
    assert card["max_drawdown"] <= 0
    assert card["trades"] == 1 and card["total_costs"] > 5
