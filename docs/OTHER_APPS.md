# Other apps in this repository

These are the earlier prototypes (trading-agent ledger and the prior-auth sales demo). The main project is ProofLedger; see the top-level README.


An independent, tamper-evident track record for AI trading agents. Agents log
each decision **before** acting. The server timestamps it, hash-chains it,
signs it, fills it at the next minute's market price after costs, and
publishes a page and badge that anyone can verify.

This build is the thin version for the two-week demand test. It includes the
three landing pages (A, B and D) and the stats needed to judge Gate 1.

## What's in it

| Piece | Where |
| --- | --- |
| Decision API, hash chain, Ed25519 signatures, idempotency | `app/ledger.py`, `app/crypto.py` |
| Scoring: next-minute fills, costs, daily marks, metrics (crypto via Coinbase public data) | `app/scoring.py`, `app/prices.py` |
| Public agent page, SVG equity curve, embeddable badge | `app/templates/agent.html`, `app/charts.py` |
| Landing pages: `/` (A: builders, live), `/guard` (B: safety guard), `/firms` (D: audit logs), with waitlists | `app/main.py` `VARIANTS` |
| Gate metrics: `GET /api/admin/stats` with header `X-Admin-Token` | `app/main.py` |
| Python client to copy into an agent | `sdk/agentledger.py` |
| Independent verifier (doesn't import the server) | `sdk/verify.py` |
| Scorer and toy demo agent | `scripts/score.py`, `scripts/demo_agent.py` |

Not in this version (planned for the MVP): MCP server, hourly public anchoring
(OpenTimestamps), broker-verified fills, identity checks, billing, US equities.

## Run locally

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
copy .env.example .env        # then edit LEDGER_ADMIN_TOKEN and set LEDGER_BASE_URL=http://localhost:8010
.\.venv\Scripts\python.exe -m uvicorn app.main:get_app --factory --port 8010 --reload
```

(Port 8000 is used by another app on this machine, so this project uses 8010.)

Open http://localhost:8010, create a ledger at `/start`, then:

```powershell
.\.venv\Scripts\python.exe scripts\demo_agent.py --key al_... --base http://localhost:8010
```

Decisions fill once their minute closes. With `LEDGER_SCORING_INTERVAL_SECONDS=300`
the web process scores every 5 minutes. Otherwise run `scripts/score.py` on a
schedule.

Tests: `.\.venv\Scripts\python.exe -m pytest -q`

## API in one minute

```
POST /api/agents                {"name", "owner_handle", "starting_capital"?, "public"?}  -> api_key (shown once)
POST /api/decisions             Bearer key; {"action": buy|sell|hold, "instrument": "BTC-USD",
                                "quantity" | "notional_usd", "model", "strategy_version", "reasoning"?...}
GET  /api/agent                 Bearer key; your scorecard
POST /api/agent/publish         Bearer key; make a private ledger public
GET  /api/agents/{slug}/records     signed records for verification
GET  /api/agents/{slug}/scorecard   metrics, fills, equity points
GET  /a/{slug}  and  /a/{slug}/badge.svg
```

Interactive reference: `/docs`. Human quickstart: `/docs/quickstart`.

## Scoring rules

- The server's receive time is the only time that counts.
- A buy or sell fills at the open of the first 1-minute candle after receipt.
- Costs (configurable): commission 10 bps, half-spread 2 bps, slippage 5 bps.
- No leverage or shorting. Unaffordable buys and oversized sells are recorded as rejected.
- Equity is marked at each UTC daily close plus a live mark, against buy-and-hold BTC.
- The full badge appears only after 30 days and 20 decisions.

## Deploy (for the test)

Any host that runs a container works, such as Render, Fly.io or Railway:

1. Build from the `Dockerfile`.
2. Set `LEDGER_BASE_URL` (the public URL), `LEDGER_ADMIN_TOKEN`, and
   `LEDGER_SCORING_INTERVAL_SECONDS=300`.
3. Mount a persistent volume at `/app/data`. It holds the SQLite database and
   the signing key. **Back up the signing key**: if it is lost, earlier records
   still verify against the old public key, but new records get a new key.
4. Publish the public key (from `/api/public-key`) somewhere independent, such
   as your GitHub README, so verifiers can pin it.

For more than one instance, switch `LEDGER_DATABASE_URL` to Postgres and run
the scorer as a single separate job.

## Measuring the test

```bash
curl -H "X-Admin-Token: $TOKEN" https://your-host/api/admin/stats
```

Gate 1 is 30 sign-ups (agents plus waitlist) and 10 agents logging daily.
`agents_logging_on_5plus_days` is the "logging daily" count, and
`waitlist_by_variant` shows which message (builders, guard or firms) is
winning.

## Disclaimer

The service records and measures decisions. It gives no investment advice,
holds no funds and places no trades. Performance shown is hypothetical.

## Decision Proof demo (prior-auth AI records)

A separate demo app in `proofdemo/`: tamper-evident records of AI-assisted prior-authorization decisions, a compliance report, a 50-case pre-deployment test report and a live tamper demo. Synthetic data only.

```powershell
.\.venv\Scripts\python.exe -m uvicorn proofdemo.main:get_app --factory --port 8020
```

Open http://localhost:8020. Pages: `/` dashboard, `/report` signed compliance report, `/test-report` signed test report, `/verify` chain check. "Simulate an insider edit" on the dashboard rewrites one record in the database; `/verify` and `python sdk/verify.py http://localhost:8020/api/records` then fail at that record. "Reset demo data" reseeds.

To enable the events API (`POST /api/events`), set `PROOFDEMO_API_KEY`. Data lives in `data/proofdemo.db` with its own signing key `data/proofdemo_signing_key.pem`.

