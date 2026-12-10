from __future__ import annotations

import asyncio
import contextlib
import logging
import re
import secrets
import time
from collections import defaultdict, deque
from datetime import timedelta
from pathlib import Path

from fastapi import Depends, FastAPI, Form, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from .charts import badge_svg, equity_svg
from .config import Settings
from .crypto import Signer, hash_api_key, new_api_key, verify_chain
from .db import Base, make_engine
from .ledger import DecisionIn, append_decision, export_record
from .models import Agent, Decision, Fill, Snapshot, WaitlistEntry
from .prices import CoinbasePrices, PriceProvider
from .scoring import compute_scorecard, run_scoring
from .util import utcnow

log = logging.getLogger("agent_ledger")
HERE = Path(__file__).parent
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# Three landing pages for the two-week demand test. Only "builders" is a live
# product; "guard" and "firms" collect interest and say so plainly.
VARIANTS = {
    "builders": {
        "path": "/",
        "eyebrow": "For people building and selling AI trading agents",
        "headline": "A track record nobody can edit, for your AI trading bot",
        "sub": "Your agent logs each decision before the market moves. We lock it, score it after fees "
               "and slippage, and give you a public page and badge anyone can verify.",
        "bullets": [
            "Logged before the outcome exists, so no backtest memory and no hindsight",
            "Scored after commission, spread and slippage, against buy-and-hold BTC",
            "Hash-chained, signed records that anyone can check with an open verifier",
            "One HTTP call or a small Python helper. Free during the beta",
        ],
        "live": True,
        "cta": "Get a free verified page",
        "list_cta": "Or get updates by email",
    },
    "guard": {
        "path": "/guard",
        "eyebrow": "For people letting an AI agent trade their brokerage account",
        "headline": "Stop your AI trading agent from losing your money",
        "sub": "We are building a safety layer that sits between your agent and your broker: limits it "
               "cannot cross, a check that it did what you asked, and an emergency stop.",
        "bullets": [
            "Maximum trade size, daily loss limit and allowed symbols",
            "Orders outside your instructions held for one-tap approval",
            "Emergency stop that cuts the agent off and cancels its open orders",
            "Alerts when your agent tries something unusual",
        ],
        "live": False,
        "list_cta": "Join the early access list",
    },
    "firms": {
        "path": "/firms",
        "eyebrow": "For fintechs, brokers and advisers deploying AI agents",
        "headline": "Tamper-proof audit logs for your firm's AI agents",
        "sub": "Every agent action recorded before execution, hash-chained, signed and exportable for "
               "compliance review. FINRA's 2026 oversight report suggests firms log agent actions and add guardrails.",
        "bullets": [
            "Append-only records with independent verification",
            "Instruction-versus-action trail for every agent order",
            "Exports for supervision and audit reviews",
            "Looking for design partners now",
        ],
        "live": False,
        "list_cta": "Request a design-partner call",
    },
}


class AgentIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    owner_handle: str = Field(min_length=1, max_length=80, description="X, Discord or GitHub handle")
    starting_capital: float | None = Field(default=None, ge=100, le=100_000_000)
    public: bool = True
    description: str = Field(default="", max_length=500)


class RateLimiter:
    """Tiny in-memory per-IP limiter for the public forms (fine for one process)."""

    def __init__(self):
        self.hits: dict[str, deque] = defaultdict(deque)

    def check(self, key: str, limit: int, window_s: int) -> None:
        now = time.monotonic()
        q = self.hits[key]
        while q and now - q[0] > window_s:
            q.popleft()
        if len(q) >= limit:
            raise HTTPException(429, "Too many requests, try again later")
        q.append(now)


def _slugify(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:40] or "agent"
    return f"{base}-{secrets.token_hex(2)}"


def create_app(settings: Settings | None = None, provider: PriceProvider | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    engine = make_engine(settings.database_url)
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(engine, expire_on_commit=False)
    signer = Signer.load_or_create(settings.signing_key_path)
    provider = provider or CoinbasePrices()
    templates = Jinja2Templates(directory=str(HERE / "templates"))
    templates.env.globals.update(base_url=settings.public_base_url, variants=VARIANTS)
    limiter = RateLimiter()

    @contextlib.asynccontextmanager
    async def lifespan(_app: FastAPI):
        task = None
        if settings.scoring_interval_seconds > 0:
            async def loop():
                while True:
                    try:
                        summary = await asyncio.to_thread(run_scoring, SessionLocal, provider, settings)
                        log.info("scoring: %s", summary)
                    except Exception:
                        log.exception("scoring loop failed")
                    await asyncio.sleep(settings.scoring_interval_seconds)
            task = asyncio.create_task(loop())
        yield
        if task:
            task.cancel()

    app = FastAPI(title="Agent Ledger", version="0.1.0", lifespan=lifespan)
    app.state.settings, app.state.SessionLocal, app.state.signer, app.state.provider = (
        settings, SessionLocal, signer, provider)
    app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")

    # ---------- helpers ----------
    def get_session():
        with SessionLocal() as session:
            yield session

    def current_agent(authorization: str | None = Header(None), session: Session = Depends(get_session)) -> Agent:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(401, "Send your API key as: Authorization: Bearer <key>")
        agent = session.scalar(select(Agent).where(Agent.api_key_hash == hash_api_key(authorization[7:].strip())))
        if agent is None:
            raise HTTPException(401, "Unknown API key")
        return agent

    def optional_owner(authorization: str | None, session: Session) -> Agent | None:
        if authorization and authorization.lower().startswith("bearer "):
            return session.scalar(select(Agent).where(Agent.api_key_hash == hash_api_key(authorization[7:].strip())))
        return None

    def visible_agent(slug: str, session: Session, authorization: str | None = None) -> Agent:
        agent = session.scalar(select(Agent).where(Agent.slug == slug))
        owner = optional_owner(authorization, session)
        if agent is None or (not agent.is_public and (owner is None or owner.id != agent.id)):
            raise HTTPException(404, "No public agent with that name")
        return agent

    def create_agent(session: Session, name: str, owner: str, capital: float | None,
                     public: bool, description: str) -> tuple[Agent, str]:
        name, owner = name.strip(), owner.strip()
        if not (1 <= len(name) <= 80) or not (1 <= len(owner) <= 80):
            raise HTTPException(422, "Name and handle must be 1 to 80 characters")
        capital = capital or settings.default_capital
        if not (100 <= capital <= 100_000_000):
            raise HTTPException(422, "Starting capital must be between 100 and 100,000,000")
        try:
            bench = provider.spot(settings.benchmark)
        except Exception:
            bench = None
        key = new_api_key()
        now = utcnow()
        agent = Agent(slug=_slugify(name), name=name, owner_handle=owner, description=description.strip()[:500],
                      api_key_hash=hash_api_key(key), starting_capital=capital, benchmark_start=bench,
                      is_public=public, public_from_start=public, made_public_at=now if public else None,
                      created_at=now)
        session.add(agent)
        session.commit()
        return agent, key

    def load_scorecard(session: Session, agent: Agent) -> tuple[dict, list[Decision], dict[int, Fill]]:
        decisions = session.scalars(select(Decision).where(Decision.agent_id == agent.id).order_by(Decision.seq)).all()
        fills = session.scalars(select(Fill).where(Fill.agent_id == agent.id)).all()
        snaps = session.scalars(select(Snapshot).where(Snapshot.agent_id == agent.id)).all()
        card = compute_scorecard(agent, list(decisions), list(fills), list(snaps), settings, utcnow())
        return card, list(decisions), {f.decision_id: f for f in fills}

    def client_ip(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    # ---------- JSON API ----------
    @app.get("/health")
    def health():
        return {"ok": True}

    @app.get("/api/public-key")
    def public_key():
        return {"algorithm": "ed25519", "public_key": signer.public_key_hex}

    @app.post("/api/agents", status_code=201)
    def api_create_agent(body: AgentIn, request: Request, session: Session = Depends(get_session)):
        limiter.check(f"agent:{client_ip(request)}", 10, 3600)
        agent, key = create_agent(session, body.name, body.owner_handle, body.starting_capital,
                                  body.public, body.description)
        return {"slug": agent.slug, "api_key": key, "page_url": f"{settings.public_base_url}/a/{agent.slug}",
                "note": "Store the API key now. It is shown only once."}

    @app.post("/api/decisions", status_code=201)
    def api_log_decision(decision: DecisionIn, response: Response,
                         idempotency_key: str | None = Header(None, max_length=100),
                         agent: Agent = Depends(current_agent), session: Session = Depends(get_session)):
        row, created = append_decision(session, signer, agent, decision, idempotency_key)
        if not created:
            response.status_code = 200
        return {**export_record(row), "replayed": not created,
                "fill_rule": "next 1-minute candle open after received_at"}

    @app.get("/api/agent")
    def api_me(agent: Agent = Depends(current_agent), session: Session = Depends(get_session)):
        card, _, _ = load_scorecard(session, agent)
        card.pop("points")
        return {"slug": agent.slug, "public": agent.is_public, **card}

    @app.post("/api/agent/publish")
    def api_publish(agent: Agent = Depends(current_agent), session: Session = Depends(get_session)):
        if not agent.is_public:
            agent.is_public, agent.made_public_at = True, utcnow()
            session.commit()
        return {"slug": agent.slug, "public": True, "page_url": f"{settings.public_base_url}/a/{agent.slug}"}

    @app.get("/api/agents/{slug}/records")
    def api_records(slug: str, authorization: str | None = Header(None), session: Session = Depends(get_session)):
        agent = visible_agent(slug, session, authorization)
        decisions = session.scalars(select(Decision).where(Decision.agent_id == agent.id).order_by(Decision.seq))
        return {"agent": agent.slug, "algorithm": "ed25519", "hash": "sha256",
                "public_key": signer.public_key_hex, "records": [export_record(d) for d in decisions]}

    @app.get("/api/agents/{slug}/scorecard")
    def api_scorecard(slug: str, authorization: str | None = Header(None), session: Session = Depends(get_session)):
        agent = visible_agent(slug, session, authorization)
        card, _, fills = load_scorecard(session, agent)
        card["points"] = [{"t": p[0].isoformat(), "equity": p[1], "benchmark": p[2]} for p in card["points"]]
        card["fills"] = [{"seq": f.seq, "status": f.status, "reason": f.reason, "instrument": f.instrument,
                          "side": f.side, "filled_at": f.filled_at.isoformat() if f.filled_at else None,
                          "market_price": f.market_price, "fill_price": f.fill_price, "quantity": f.quantity,
                          "commission": f.commission, "friction": f.friction}
                         for f in sorted(fills.values(), key=lambda f: f.seq)]
        card["cost_model_bps"] = {"commission": settings.commission_bps, "half_spread": settings.half_spread_bps,
                                  "slippage": settings.slippage_bps}
        return card

    @app.get("/api/admin/stats")
    def admin_stats(x_admin_token: str | None = Header(None), session: Session = Depends(get_session)):
        if not settings.admin_token or not x_admin_token or not secrets.compare_digest(x_admin_token, settings.admin_token):
            raise HTTPException(403, "Forbidden")
        now = utcnow()
        waitlist = dict(session.execute(select(WaitlistEntry.variant, func.count()).group_by(WaitlistEntry.variant)).all())
        active_24h = session.scalar(select(func.count(func.distinct(Decision.agent_id)))
                                    .where(Decision.received_at >= now - timedelta(days=1)))
        # Agents that logged on at least 5 different days: "logging daily" for Gate 1.
        days_per_agent = session.execute(
            select(Decision.agent_id, func.count(func.distinct(func.date(Decision.received_at))))
            .group_by(Decision.agent_id)).all()
        return {
            "agents_total": session.scalar(select(func.count(Agent.id))),
            "agents_public": session.scalar(select(func.count(Agent.id)).where(Agent.is_public)),
            "agents_logged_last_24h": active_24h,
            "agents_logging_on_5plus_days": sum(1 for _, n in days_per_agent if n >= 5),
            "decisions_total": session.scalar(select(func.count(Decision.id))),
            "waitlist_by_variant": waitlist,
            "waitlist_total": sum(waitlist.values()),
        }

    # ---------- HTML pages ----------
    def landing(request: Request, variant: str):
        return templates.TemplateResponse(request, "landing.html", {"v": VARIANTS[variant], "variant": variant})

    @app.get("/", response_class=HTMLResponse)
    def page_builders(request: Request):
        return landing(request, "builders")

    @app.get("/guard", response_class=HTMLResponse)
    def page_guard(request: Request):
        return landing(request, "guard")

    @app.get("/firms", response_class=HTMLResponse)
    def page_firms(request: Request):
        return landing(request, "firms")

    @app.post("/waitlist", response_class=HTMLResponse)
    def join_waitlist(request: Request, email: str = Form(...), variant: str = Form(...), note: str = Form(""),
                      session: Session = Depends(get_session)):
        limiter.check(f"waitlist:{client_ip(request)}", 20, 3600)
        email = email.strip()
        if variant not in VARIANTS or not EMAIL_RE.match(email) or len(email) > 254:
            raise HTTPException(422, "Please enter a valid email address")
        session.add(WaitlistEntry(email=email, variant=variant, note=note.strip()[:500]))
        session.commit()
        return templates.TemplateResponse(request, "thanks.html", {"v": VARIANTS[variant]})

    @app.get("/start", response_class=HTMLResponse)
    def page_start(request: Request):
        return templates.TemplateResponse(request, "start.html", {"default_capital": settings.default_capital})

    @app.post("/start", response_class=HTMLResponse)
    def submit_start(request: Request, name: str = Form(...), owner_handle: str = Form(...),
                     starting_capital: float = Form(10_000.0), description: str = Form(""),
                     public: str | None = Form(None), session: Session = Depends(get_session)):
        limiter.check(f"agent:{client_ip(request)}", 10, 3600)
        agent, key = create_agent(session, name, owner_handle, starting_capital, public is not None, description)
        return templates.TemplateResponse(request, "created.html", {"agent": agent, "api_key": key})

    @app.get("/docs/quickstart", response_class=HTMLResponse)
    def page_docs(request: Request):
        return templates.TemplateResponse(request, "docs.html", {"s": settings})

    @app.get("/a/{slug}", response_class=HTMLResponse)
    def page_agent(slug: str, request: Request, session: Session = Depends(get_session)):
        agent = visible_agent(slug, session)
        card, decisions, fills = load_scorecard(session, agent)
        ok, n_verified, error = verify_chain([export_record(d) for d in decisions], signer.public_key_hex)
        private_days = None
        if not agent.public_from_start and agent.made_public_at:
            private_days = (agent.made_public_at - agent.created_at).days
        return templates.TemplateResponse(request, "agent.html", {
            "agent": agent, "card": card, "decisions": list(reversed(decisions))[:200], "fills": fills,
            "chart": equity_svg(card["points"]), "chain_ok": ok, "chain_n": n_verified, "chain_error": error,
            "private_days": private_days, "s": settings,
        })

    @app.get("/a/{slug}/badge.svg")
    def badge(slug: str, session: Session = Depends(get_session)):
        agent = visible_agent(slug, session)
        card, _, _ = load_scorecard(session, agent)
        days = int(card["days_live"])
        if card["badge_eligible"]:
            r = card["net_return"]
            svg = badge_svg("verified ledger", f"{r:+.1%} net · {days}d · DD {card['max_drawdown']:.0%}",
                            "#1a7f37" if r >= 0 else "#b42318")
        else:
            svg = badge_svg("verified ledger", f"tracking · day {days}", "#6b7280")
        return Response(svg, media_type="image/svg+xml", headers={"Cache-Control": "max-age=600"})

    @app.get("/docs/", include_in_schema=False)
    def docs_redirect():
        return RedirectResponse("/docs/quickstart")

    return app


def get_app() -> FastAPI:
    """Entry point for `uvicorn app.main:get_app --factory`."""
    logging.basicConfig(level=logging.INFO)
    return create_app()
