"""Turn logged decisions into modelled fills, daily marks and metrics.

Rules (published on every agent page):
- A decision fills at the open of the first 1-minute candle that starts
  after the server received it. The agent never supplies the price.
- Buys pay market * (1 + (half_spread + slippage) bps); sells receive
  market * (1 - (half_spread + slippage) bps). Commission is charged on notional.
- No leverage, no shorting: buys need cash, sells need a position.
- Equity is marked at each UTC day's close, plus a provisional live mark today.
"""
from __future__ import annotations

import logging
import math
import statistics
from dataclasses import dataclass
from datetime import datetime, time, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from .config import Settings
from .models import Agent, Decision, Fill, Snapshot
from .prices import PriceProvider
from .util import utcnow

log = logging.getLogger(__name__)

EPS = 1e-9
NO_DATA_TIMEOUT = timedelta(minutes=30)


@dataclass(frozen=True)
class CostModel:
    commission_bps: float
    half_spread_bps: float
    slippage_bps: float

    @classmethod
    def from_settings(cls, s: Settings) -> "CostModel":
        return cls(s.commission_bps, s.half_spread_bps, s.slippage_bps)


def next_minute(dt: datetime) -> datetime:
    return dt.replace(second=0, microsecond=0) + timedelta(minutes=1)


def replay(starting_capital: float, fills: list[Fill], until: datetime | None = None) -> tuple[float, dict[str, float]]:
    """Cash and positions after applying filled fills (in seq order) before `until`."""
    cash = starting_capital
    pos: dict[str, float] = {}
    for f in fills:
        if f.status != "filled" or (until is not None and f.filled_at >= until):
            continue
        if f.side == "buy":
            cash -= f.notional + f.commission
            pos[f.instrument] = pos.get(f.instrument, 0.0) + f.quantity
        else:
            cash += f.notional - f.commission
            pos[f.instrument] = pos.get(f.instrument, 0.0) - f.quantity
    return cash, {k: v for k, v in pos.items() if abs(v) > EPS}


def _reject(agent: Agent, d: Decision, reason: str) -> Fill:
    return Fill(decision_id=d.id, agent_id=agent.id, seq=d.seq, instrument=d.instrument,
                side=d.action, status="rejected", reason=reason)


def fill_pending(session: Session, provider: PriceProvider, agent: Agent, costs: CostModel, now: datetime) -> int:
    decisions = session.scalars(
        select(Decision)
        .where(Decision.agent_id == agent.id, Decision.action.in_(("buy", "sell")))
        .order_by(Decision.seq)
    ).all()
    existing = {f.decision_id: f for f in session.scalars(select(Fill).where(Fill.agent_id == agent.id))}
    cash, pos = replay(agent.starting_capital, sorted(existing.values(), key=lambda f: f.seq))
    created = 0
    for d in decisions:
        if d.id in existing:
            continue
        start = next_minute(d.received_at)
        if now < start + timedelta(minutes=1):
            break  # the fill candle has not closed yet; keep seq order
        quote = provider.first_trade_open(d.instrument, start)
        if quote is None:
            if now >= start + NO_DATA_TIMEOUT:
                session.add(_reject(agent, d, "no_market_data"))
                created += 1
                continue
            break
        filled_at, market = quote
        sign = 1 if d.action == "buy" else -1
        price = market * (1 + sign * (costs.half_spread_bps + costs.slippage_bps) / 10_000)
        qty = d.quantity if d.quantity is not None else d.notional_usd / price
        notional = qty * price
        commission = notional * costs.commission_bps / 10_000
        if d.action == "buy":
            if notional + commission > cash + EPS:
                session.add(_reject(agent, d, "insufficient_cash"))
                created += 1
                continue
            cash -= notional + commission
            pos[d.instrument] = pos.get(d.instrument, 0.0) + qty
        else:
            held = pos.get(d.instrument, 0.0)
            if qty > held + EPS:
                session.add(_reject(agent, d, "insufficient_position"))
                created += 1
                continue
            cash += notional - commission
            pos[d.instrument] = held - qty
        session.add(Fill(
            decision_id=d.id, agent_id=agent.id, seq=d.seq, instrument=d.instrument, side=d.action,
            status="filled", filled_at=filled_at, market_price=market, fill_price=price,
            quantity=qty, notional=notional, commission=commission, friction=abs(price - market) * qty,
        ))
        created += 1
    session.commit()
    return created


def _value(cash: float, pos: dict[str, float], price_of) -> float | None:
    total = cash
    for inst, qty in pos.items():
        px = price_of(inst)
        if px is None:
            return None
        total += qty * px
    return total


def _upsert(session: Session, existing: dict, agent: Agent, day, equity, bench, provisional: bool) -> None:
    snap = existing.get(day)
    if snap is None:
        snap = Snapshot(agent_id=agent.id, day=day)
        session.add(snap)
        existing[day] = snap
    snap.equity, snap.benchmark_price, snap.provisional, snap.updated_at = equity, bench, provisional, utcnow()


def update_snapshots(session: Session, provider: PriceProvider, agent: Agent, benchmark: str, now: datetime) -> int:
    fills = sorted(
        session.scalars(select(Fill).where(Fill.agent_id == agent.id, Fill.status == "filled")),
        key=lambda f: f.seq,
    )
    existing = {s.day: s for s in session.scalars(select(Snapshot).where(Snapshot.agent_id == agent.id))}
    written = 0
    day, today = agent.created_at.date(), now.date()
    while day < today:
        snap = existing.get(day)
        if snap is None or snap.provisional:
            end = datetime.combine(day + timedelta(days=1), time())
            cash, pos = replay(agent.starting_capital, fills, until=end)
            equity = _value(cash, pos, lambda inst, d=day: provider.daily_close(inst, d))
            if equity is not None:
                _upsert(session, existing, agent, day, equity, provider.daily_close(benchmark, day), False)
                written += 1
        day += timedelta(days=1)
    cash, pos = replay(agent.starting_capital, fills)
    equity = _value(cash, pos, provider.spot)
    if equity is not None:
        _upsert(session, existing, agent, today, equity, provider.spot(benchmark), True)
        written += 1
    session.commit()
    return written


def run_scoring(SessionLocal: sessionmaker, provider: PriceProvider, settings: Settings,
                now: datetime | None = None) -> dict:
    now = now or utcnow()
    costs = CostModel.from_settings(settings)
    summary = {"agents": 0, "fills": 0, "snapshots": 0, "errors": 0}
    with SessionLocal() as session:
        agent_ids = session.scalars(select(Agent.id)).all()
    for agent_id in agent_ids:
        with SessionLocal() as session:
            agent = session.get(Agent, agent_id)
            try:
                summary["fills"] += fill_pending(session, provider, agent, costs, now)
                summary["snapshots"] += update_snapshots(session, provider, agent, settings.benchmark, now)
                summary["agents"] += 1
            except Exception:
                session.rollback()
                summary["errors"] += 1
                log.exception("scoring failed for agent %s", agent.slug)
    return summary


def compute_scorecard(agent: Agent, decisions: list[Decision], fills: list[Fill],
                      snapshots: list[Snapshot], settings: Settings, now: datetime) -> dict:
    snaps = sorted(snapshots, key=lambda s: s.day)
    start = agent.starting_capital
    points = [(agent.created_at, start, agent.benchmark_start)]
    for s in snaps:
        t = now if s.provisional else datetime.combine(s.day, time(23, 59, 59))
        points.append((t, s.equity, s.benchmark_price))

    equity_now = points[-1][1]
    peak, max_dd = -math.inf, 0.0
    for _, e, _ in points:
        peak = max(peak, e)
        max_dd = min(max_dd, e / peak - 1)

    bench_start = agent.benchmark_start or next((b for _, _, b in points[1:] if b), None)
    bench_now = points[-1][2]
    bench_return = bench_now / bench_start - 1 if bench_start and bench_now and len(points) > 1 else None

    closes = [s.equity for s in snaps if not s.provisional]
    rets = [closes[i] / closes[i - 1] - 1 for i in range(1, len(closes))]
    sharpe = None
    if len(rets) >= 30 and statistics.pstdev(rets) > 0:
        sharpe = statistics.mean(rets) / statistics.pstdev(rets) * math.sqrt(365)

    filled = [f for f in fills if f.status == "filled"]
    versions: list[dict] = []
    seen = set()
    for d in sorted(decisions, key=lambda d: d.seq):
        key = (d.model, d.strategy_version)
        if key not in seen:
            seen.add(key)
            versions.append({"model": d.model, "strategy_version": d.strategy_version,
                             "from_seq": d.seq, "since": d.received_at})

    days_live = (now - agent.created_at).total_seconds() / 86400
    return {
        "starting_capital": start,
        "equity": equity_now,
        "net_return": equity_now / start - 1,
        "benchmark": settings.benchmark,
        "benchmark_return": bench_return,
        "excess_return": (equity_now / start - 1) - bench_return if bench_return is not None else None,
        "max_drawdown": max_dd,
        "sharpe": sharpe,
        "days_live": days_live,
        "decisions": len(decisions),
        "trades": len(filled),
        "rejected": sum(1 for f in fills if f.status == "rejected"),
        "pending": sum(1 for d in decisions if d.action in ("buy", "sell")) - len(fills),
        "total_costs": sum(f.commission + f.friction for f in filled),
        "last_decision_at": max((d.received_at for d in decisions), default=None),
        "versions": versions,
        "points": points,
        "badge_eligible": days_live >= settings.badge_min_days and len(decisions) >= settings.badge_min_decisions,
    }
