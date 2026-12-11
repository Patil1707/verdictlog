# Verdictlog

[![tests](https://github.com/Patil1707/verdictlog/actions/workflows/tests.yml/badge.svg)](https://github.com/Patil1707/verdictlog/actions/workflows/tests.yml) [![license](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE) ![python](https://img.shields.io/badge/python-3.10%2B-blue.svg)

**Prove what your AI did.** Verdictlog is an open-source, tamper-evident record of AI decisions. Every AI recommendation, human review and final decision is hash-chained, signed and committed to a Merkle log. Outside witnesses cosign it, so nobody can quietly rewrite history, including whoever runs the ledger.

Anyone can verify the records on their own machine, in a browser or with the CLI, without trusting the server.

![Verdictlog console: compliance findings, a case timeline, an inclusion proof and in-browser verification](docs/images/console.gif)

```
 your AI agent ──► Verdictlog ──► signed checkpoints ──► outside witness cosigns
                       │
                       └──► auditor / regulator / customer verifies independently
```

## Why

AI agents now approve claims, screen applicants, move money and send emails. When something goes wrong, people ask:

- Did the AI decide, or did a human?
- Which model and policy version was used?
- Can you prove the log wasn't edited afterwards?

Ordinary logs can be edited by anyone with database access. Verdictlog records can't be changed without detection.

## 60-second quickstart

```bash
pip install "git+https://github.com/Patil1707/verdictlog"    # soon: pip install verdictlog
verdictlog demo
```

Your browser opens the console, already signed in, with an AI-assisted prior-authorization stream (synthetic data). You'll see:

- compliance findings, such as a denial with no clinician or an 18-second "rubber stamp" review
- each case's timeline: what the AI proposed, who reviewed it and for how long, the final decision
- a **Verify in this browser** button that re-checks every hash, signature and Merkle root locally

## Log decisions from your agent

```python
from verdictlog.client import Verdictlog, Fingerprinter

vl = Verdictlog(api_key="vl_...", base_url="http://localhost:8030")
fp = Fingerprinter(secret=MY_32_BYTE_SECRET)          # keep this secret on your side

vl.log("prior-auth", {
    "type": "decision.proposed",
    "subject": "case-8812",                             # a pseudonymous reference, never a name
    "actor": {"type": "ai", "id": "pa-agent", "model": "pa-model", "model_version": "2.4"},
    "outcome": "deny",
    "policy": {"id": "LS-MRI", "version": "3"},
    "confidence": "0.88",
    "evidence": {"clinical_inputs": fp.digest(chart_text)},   # fingerprint, not the data
})
```

Retries are safe: each call carries an idempotency key. Use `log_batch` for up to 500 events at once.

## Record agents automatically

### LangChain / LangGraph

```bash
pip install -e ".[langchain]"
```

```python
from verdictlog.client import Verdictlog, Fingerprinter
from verdictlog.integrations.langchain import VerdictlogCallbackHandler

handler = VerdictlogCallbackHandler(
    Verdictlog(api_key="vl_...", base_url="http://localhost:8030"),
    stream="support-agent", agent_id="support-agent",
    fingerprinter=Fingerprinter(MY_32_BYTE_SECRET),
    fail_closed=True,          # a tool does not run if its request can't be recorded
)
agent.invoke({"messages": [...]}, config={"callbacks": [handler]})
```

Every tool call is logged as `action.requested` before it runs and `action.executed` after it returns. Every model call is logged with its model name. Arguments, results, prompts and responses are stored only as fingerprints.

### MCP: record every tool call, from any agent

Put the recording proxy in front of any MCP server. The agent sees the same tools, and every call goes on the record first:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "verdictlog",
      "args": ["mcp-proxy", "--stream", "agent-actions", "--agent-id", "claude-desktop",
               "--fail-closed", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/data"],
      "env": {"VL_API_KEY": "vl_...", "VL_BASE_URL": "http://localhost:8030",
              "VL_FINGERPRINT_SECRET": "at-least-32-characters-kept-on-your-side"}
    }
  }
}
```

This works in Claude Desktop, Cursor and any other MCP client (`pip install -e ".[mcp]"`). With `--fail-closed`, a call that can't be recorded is refused, so nothing the agent does is off the record. The agent can't edit what was logged.

There is also an MCP server that gives an agent tools to log its own decisions and check the record (`record_decision`, `compliance_report`, `verify_log`):

```json
{"command": "verdictlog", "args": ["mcp-server", "--stream", "prior-auth", "--agent-id", "pa-agent",
 "--model", "claude", "--model-version", "2026-06"], "env": {"VL_API_KEY": "vl_..."}}
```

## Verify independently

```bash
verdictlog verify --base http://localhost:8030 --stream prior-auth --api-key vl_... \
    --keys ledger_keys.json --witness-keys witness_keys.json --min-cosignatures 1
```

This checks every record's hash, chain link and signature, the checkpoint signature and Merkle root, and the outside witness cosignatures. It fails if anything was altered or if no trusted witness cosigned.

## Run it for real

### With Docker

```bash
docker compose up -d                       # ledger on Postgres plus an outside witness
docker compose exec ledger verdictlog create-org acme "Acme Health"
docker compose exec ledger verdictlog create-key acme --scopes events:write records:read checkpoints:write streams:admin
```

Open http://localhost:8030. The compose file is for trials: its witness trusts the ledger's key on first start. In production, run the witness on separate infrastructure and pass the key with `--trust`.

### Without Docker

```bash
verdictlog create-org acme "Acme Health"
verdictlog create-stream acme prior-auth --profile us.prior_auth.v2
verdictlog create-key acme --scopes events:write records:read checkpoints:write
verdictlog serve --port 8030
```

Settings come from environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `VL_DATABASE_URL` | `sqlite:///./data/verdictlog.db` | SQLite or Postgres (`pip install -e ".[postgres]"`) |
| `VL_KEYS_DIR` | `./data/verdictlog_keys` | Ed25519 signing keys (rotate with `verdictlog rotate-signing-key`) |
| `VL_LOG_ORIGIN` | `localhost` | This deployment's public name, included in every checkpoint |
| `VL_CHECKPOINT_INTERVAL_SECONDS` | `60` | How often to sign a new checkpoint |
| `VL_WITNESS_URLS` | (none) | Comma-separated outside witnesses |
| `VL_RATE_LIMIT_PER_MINUTE` | `1200` | Per API key |
| `VL_RATE_LIMIT_BACKEND` | `auto` | `database` shares the limit across server processes; `auto` uses it unless on SQLite |
| `VL_MAX_BODY_BYTES` | `2000000` | Larger requests are refused (413) before being read |

### Outside witness

Run a witness on separate infrastructure, ideally operated by another party such as a customer, auditor or insurer:

```bash
verdictlog witness --trust <ledger public key hex> --port 8040
export VL_WITNESS_URLS=http://witness-host:8040
```

The witness:

- cosigns a checkpoint only with a consistency proof that the log only grew
- refuses rollbacks and forks, and keeps them as evidence at `GET /v1/evidence`

## Compliance profiles

`us.prior_auth.v1` is the **community baseline** for AI-assisted prior authorization. It has four starter checks:
- a denial not decided by a licensed clinician
- a denial reviewed by a non-clinician
- a clinician agreeing with an AI denial in under 60 seconds
- a member who was never notified

Use it for testing, demos and self-hosting. It isn't mapped to a specific state law and isn't legal advice.

`us.prior_auth.v2` keeps those checks (the short-review check now counts clinicians only, and is a signal to look closer, not a verdict) and adds **proof of clinical review**: see the next section.

Rule packs that track individual state and federal requirements as they change, such as California SB 1120, are maintained separately and plug in as installable packages. See [docs/RULE_PACKS.md](docs/RULE_PACKS.md) to write your own, and run `verdictlog profiles` to list what's installed.

## Proof of clinical review

Laws such as California SB 1120 say only a licensed physician or other qualified licensed professional may deny care for medical necessity. A database row saying "a clinician reviewed it" is the system's claim. Verdictlog records three things that make it evidence:

| Question | How it's recorded |
|---|---|
| Did *that* clinician make the decision? | The reviewer signs the `decision.reviewed` event with **their own key**, held on their device. The ledger rejects a bad signature on arrival; the verifier and the browser check it again. Keys are tied to a reviewer by a `reviewer.enrolled` event. |
| Were they licensed? | `credential.verified` records a lookup in the public **NPI registry** (NPPES): active NPI, individual provider, licence listed for the state. The registry response is fingerprinted. |
| Did they look at the case? | `review.evidence_viewed` records what the reviewer opened (as fingerprints, never the content) and for how long, before deciding. |

```bash
verdictlog reviewer keygen --out ph-101.key            # on the reviewer's device; prints the public key
verdictlog reviewer enroll --stream prior-auth --reviewer-id ph-101 --role physician --public-key <hex>
verdictlog reviewer verify-npi --stream prior-auth --reviewer-id ph-101 --npi 1234567893 --license-state CA
```

```python
from verdictlog.reviewers import ReviewerKey, evidence_viewed_event

key = ReviewerKey.from_private_hex(stored_on_device)
vl.log("prior-auth", evidence_viewed_event("case-8812", "ph-101", "physician",
                                           {"clinical_notes": fp.digest(notes)}, duration_ms=240_000))
vl.log("prior-auth", key.sign({"type": "decision.reviewed", "subject": "case-8812", "outcome": "deny",
                               "duration_ms": 410_000, "occurred_at": "2026-12-11T15:04:05Z",
                               "actor": {"type": "human", "id": "ph-101", "role": "physician"}}))
```

`us.prior_auth.v2` flags a denial when its clinical review is **unsigned** (or signed by a key not enrolled for that reviewer), the reviewer had **no current credential check**, or the reviewer **opened no evidence** first.

Limits, stated plainly:
- The NPI registry confirms an active NPI and a listed licence. It isn't primary-source licence verification; record a state-board or credentials-verification-service check through the same event when you need one.
- Today the reviewer key is an Ed25519 key the reviewer's app holds. Passkeys (Face ID, Touch ID, security keys via WebAuthn) are on the roadmap.
- Evidence-viewed records show what the reviewer's software reported opening. They're as good as the integration that sends them.

## Security

- API keys are stored hashed, scoped by permission and limited per minute (shared across processes on Postgres).
- Event fields are strictly validated; unknown fields and free text where a reference is expected are rejected.
- Requests over `VL_MAX_BODY_BYTES` are refused before being read.
- The console is served with a strict Content-Security-Policy and can't be framed.
- Run the server behind HTTPS (a reverse proxy or your hosting provider): it doesn't terminate TLS itself.

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## How it works

| Layer | Standard |
|---|---|
| Record format | Canonical JSON with no floats (a strict subset of RFC 8785) |
| Per-record integrity | SHA-256 hash chain plus an Ed25519 signature per record, with key IDs and rotation |
| Log | RFC 6962 / 9162 Merkle tree with signed checkpoints, inclusion proofs and consistency proofs (the Certificate Transparency design) |
| Witnessing | Cosigning witnesses in the transparency-log model (as in Sigsum and C2SP tlog-witness) |
| Privacy | No personal data in events; HMAC-SHA256 fingerprints made client-side |
| Event spec | [`verdictlog.event/v1`](docs/SPEC.md) with industry profiles (`generic.v1`, `us.prior_auth.v1`, `us.prior_auth.v2`) |
| Rule packs | Installable plug-ins with versions and legal references ([docs/RULE_PACKS.md](docs/RULE_PACKS.md)) |

Read the full [specification](docs/SPEC.md).

## API

Interactive docs are at `/docs` on a running server. Main endpoints:

| Method | Path | Scope |
|---|---|---|
| POST | `/v1/streams/{name}/events` (and `/events/batch`) | `events:write` |
| GET | `/v1/streams/{name}/records` | `records:read` |
| POST | `/v1/streams/{name}/checkpoints` | `checkpoints:write` |
| GET | `/v1/streams/{name}/proofs/inclusion?seq=` | `records:read` |
| GET | `/v1/streams/{name}/proofs/consistency?old=&new=` | `records:read` |
| GET | `/v1/streams/{name}/report` | `records:read` |
| GET | `/v1/keys` | public |

## Roadmap

Version 0.1, early. The cryptography and proofs are tested against an independent verifier, in Python and in the browser.

Coming next:

- Database migrations, for safe upgrades between versions (Alembic)
- Certified timestamps as a second kind of outside witness (RFC 3161)
- Signing keys held in secure cloud hardware (KMS/HSM)
- Faster proofs for very large logs (stored Merkle nodes)
- Passkey reviewer signatures (WebAuthn: Face ID, Touch ID, security keys)
- Primary-source licence checks (state boards, credentials-verification services)

Tested on Linux, Windows and macOS, Python 3.10 to 3.13, on SQLite and Postgres, plus the Docker image.

## Development

```bash
pip install -e ".[dev]"
pytest                                                   # SQLite
VL_TEST_POSTGRES_URL=postgresql+psycopg://user:pass@localhost/postgres pytest   # also Postgres
```

## License

Apache-2.0. Copyright 2026 Piyush Patil. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
