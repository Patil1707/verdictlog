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

Your browser opens the console, already signed in, with two AI-assisted prior-authorization streams:

- `prior-auth`: a short synthetic story with one of each problem planted
- `ca-imr-cases`: **120 real California appeal cases** (health-plan denials that went to Independent Medical Review, from the [DMHC's open data](https://lab.data.ca.gov/dataset/independent-medical-review-imr-determinations-trend), CC BY). The case types and appeal outcomes are real (two in three of these denials were overturned); the AI recommendations, reviewers and review times are synthetic. See [verdictlog/demo_data/README.md](verdictlog/demo_data/README.md).

You'll see:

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

Pass a purpose to keep fingerprints of different kinds of data unlinkable: `fp.digest(member_id, "member_id")` and `fp.digest(member_id, "claim_id")` use different keys derived from your secret (HKDF-SHA256), so the same value gives different fingerprints in different fields.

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
verdictlog verify --base http://localhost:8030 --stream prior-auth --api-key vl_... --org acme-health \
    --keys ledger_keys.json --witness-keys witness_keys.json --min-cosignatures 1 \
    --state verify-state.json --witness https://witness.example
```

This checks that every record and checkpoint belongs to the org and stream you asked for, then every record's hash, chain link and signature, each reviewer's signature against their enrolled key, the checkpoint signature and Merkle root, and the outside witness cosignatures. It fails if anything was altered or if no trusted witness cosigned.

A log that quietly drops its newest records is still valid on its own, so tell the verifier what it saw before: `--state` remembers the size and root of each run (the next run must extend them), and `--witness` requires everything that witness cosigned. An empty stream fails unless you pass `--allow-empty`. Network or server errors exit with code 2 and a plain message.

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
| `VL_WITNESS_KEYS` | (none) | Witness public keys (hex, comma-separated) to check cosignatures against. Without them each witness's published key is used. Invalid cosignatures are never stored |
| `VL_RATE_LIMIT_PER_MINUTE` | `1200` | Per API key |
| `VL_RATE_LIMIT_BACKEND` | `auto` | `database` shares the limit across server processes; `auto` uses it unless on SQLite |
| `VL_MAX_BODY_BYTES` | `2000000` | Larger requests are refused (413) before being read |
| `VL_EXPOSE_DOCS` | `true` | Serve the interactive API docs at `/docs` |
| `VL_AUTO_MIGRATE` | `true` | Upgrade the database schema at start-up. Set `false` in production to upgrade explicitly with `verdictlog db upgrade` after a backup; the server then refuses to start on an old schema |

Database schema changes ship as Alembic migrations. `verdictlog db current` shows the schema version, `verdictlog db upgrade` applies new migrations (`--target witness` for a witness database). Databases created by version 0.1 are adopted automatically.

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

Laws such as California SB 1120 say only a licensed physician or other qualified licensed professional may deny care for medical necessity. A database row saying "a clinician reviewed it" is the system's claim. Verdictlog records four things that make it evidence:

| Question | How it's recorded |
|---|---|
| Did *that* clinician make the decision? | The reviewer signs the `decision.reviewed` event **themselves**: with a **passkey** (Face ID, Windows Hello, a security key, via WebAuthn) or an Ed25519 key their app holds. The ledger rejects a bad signature on arrival; the verifier and the browser check it again. Keys are tied to a reviewer by a `reviewer.enrolled` event. |
| Is their identity real? | `credential.verified` with `check: npi` records a lookup in the public **NPI registry** (NPPES): active NPI, individual provider. The registry response is fingerprinted. |
| Were they licensed, in the right state? | `credential.verified` with `check: state_license` records a primary-source licence check: the state board (or a credentials-verification service), status, expiry, and a fingerprint of the board's record. An NPI alone does not show a licence. |
| Did they look at the case? | `review.evidence_viewed` records what the reviewer opened (as fingerprints, never the content) and for how long, before deciding. |

### Passkey sign-off

The passkey signs a fingerprint of the exact decision in one specific log: the WebAuthn challenge is `SHA-256("verdictlog.review/v2\n" + org + "/" + stream + "\n" + canonical decision)`. Anyone can later check the reviewer approved those exact words, for that organisation's record, with the user verified by biometric or PIN, on the enrolled site, without trusting the server.

- In the console, open a stream and choose **Reviewer sign-off**: enroll a passkey, then review and sign a decision. The page recomputes the challenge itself before asking the passkey to sign.
- From your own app: `POST /v1/streams/{name}/events/prepare` with the draft review returns the normalized event and its challenge. Recompute the challenge, show the reviewer the decision, call `navigator.credentials.get` with it, then post the event with an `attestation` of `alg: "webauthn"` (see the [spec](docs/SPEC.md)).

Enrolling reviewers and recording credential checks need an API key with the `reviewers:admin` scope, so the system that writes decisions can't also vouch for who the reviewers are. The ledger refuses a signed review unless the key was enrolled for that reviewer earlier in the same stream, and refuses the same signed review twice.

### From the command line

```bash
verdictlog reviewer keygen --out ph-101.key            # Ed25519 alternative to a passkey; prints the public key
verdictlog reviewer enroll --stream prior-auth --reviewer-id ph-101 --role physician --public-key <hex>
verdictlog reviewer verify-npi --stream prior-auth --reviewer-id ph-101 --npi 1234567893
verdictlog reviewer record-license --stream prior-auth --reviewer-id ph-101 --state CA --license A12345 \
    --status active --source ca-medical-board --license-expires 2028-06-30 --evidence-file board-record.pdf
```

```python
from verdictlog.reviewers import ReviewerKey, evidence_viewed_event

key = ReviewerKey.from_private_hex(stored_on_device)
vl.log("prior-auth", evidence_viewed_event("case-8812", "ph-101", "physician",
                                           {"clinical_notes": fp.digest(notes, "clinical_notes")}, duration_ms=240_000))
vl.log("prior-auth", key.sign({"type": "decision.reviewed", "subject": "case-8812", "outcome": "deny",
                               "duration_ms": 410_000, "occurred_at": "2026-12-11T15:04:05Z",
                               "actor": {"type": "human", "id": "ph-101", "role": "physician"}},
                              org="acme-health", stream="prior-auth"))
```

`us.prior_auth.v2` only counts a clinical review that agrees with the final denial (a signed "approve" never covers a "deny"). It flags a denial when that review is **unsigned**, the reviewer had **no current NPI check**, **no current licence check** (in the case's state, when the decision carries `attrs.jurisdiction`), or **opened no evidence** first; when the denial was **finalized against the clinician's last review**; when **no review time** was recorded; and when an event was **recorded more than 48 hours after it says it happened** (a late batch, or backdating: the ledger can vouch only for when it received each event). A short review is reported as a signal to look closer, not as proof of a bad review.

Limits, stated plainly:
- Passkeys: ES256 and EdDSA are supported (RS256 is not). The signature counter isn't checked, because synced passkeys report zero. Enrollment records the key the browser reported (attestation "none"); it's vouched for by whoever holds `reviewers:admin`, not by the authenticator's maker.
- Licence checks are as good as the source you record. Verdictlog stores who checked, where, when and a fingerprint of the board's record; it doesn't scrape state boards for you.
- Evidence-viewed records show what the reviewer's software reported opening. They're as good as the integration that sends them.

## Security

- API keys are stored hashed, scoped by permission and limited per minute (shared across processes on Postgres).
- Event fields are strictly validated: unknown fields, impossible dates, dates in the future and invalid Unicode are rejected, as is free text where a reference is expected.
- Obvious personal data is refused: `attrs` named like personal fields (`patient_name`, `dob`, `address`, `phone`, `email`, `mrn`…) and email addresses, social security numbers and phone numbers in any text field. This is a guard against mistakes. It can't recognise every name, so integrations must still send only pseudonymous references and fingerprints.
- The browser verifier fails closed (an unknown key or bad signature is a failure, not "can't check"), and you can pin the ledger's keys in it. Witness cosignatures are checked by the CLI with keys you pin, and by the ledger before it stores them.
- The witness keeps evidence only of what the log's own signatures prove, so nobody can plant false fork or rollback alarms.
- Signing keys are written owner-only (0600, in a 0700 folder).
- Requests over `VL_MAX_BODY_BYTES` are refused before being read.
- The console is served with a strict Content-Security-Policy and can't be framed.
- Run the server behind HTTPS (a reverse proxy or your hosting provider): it doesn't terminate TLS itself.

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## How it works

| Layer | Standard |
|---|---|
| Record format | Canonical JSON with no floats or integers beyond 2^53 (a strict subset of RFC 8785) |
| Per-record integrity | SHA-256 hash chain plus an Ed25519 signature per record, with key IDs and rotation |
| Log | RFC 6962 / 9162 Merkle tree with signed checkpoints, inclusion proofs and consistency proofs (the Certificate Transparency design) |
| Witnessing | Cosigning witnesses in the transparency-log model (as in Sigsum and C2SP tlog-witness) |
| Reviewer signatures | W3C WebAuthn passkeys (ES256, EdDSA) bound to the exact decision, or Ed25519 |
| Privacy | No personal data in events; HMAC-SHA256 fingerprints made client-side, with a separate HKDF-derived key per purpose |
| Schema changes | Alembic migrations, checked against the models in CI on SQLite and Postgres |
| Event spec | [`verdictlog.event/v1`](docs/SPEC.md) with industry profiles (`generic.v1`, `us.prior_auth.v1`, `us.prior_auth.v2`) |
| Rule packs | Installable plug-ins with versions and legal references ([docs/RULE_PACKS.md](docs/RULE_PACKS.md)) |

Read the full [specification](docs/SPEC.md).

## API

Interactive docs are at `/docs` on a running server. Main endpoints:

| Method | Path | Scope |
|---|---|---|
| POST | `/v1/streams/{name}/events` (and `/events/batch`) | `events:write`; plus `reviewers:admin` for `reviewer.enrolled` and `credential.verified` |
| POST | `/v1/streams/{name}/events/prepare` | `events:write` (validates a draft and returns its passkey challenge; records nothing) |
| GET | `/v1/streams/{name}/records` | `records:read` |
| POST | `/v1/streams/{name}/checkpoints` | `checkpoints:write` |
| GET | `/v1/streams/{name}/proofs/inclusion?seq=` | `records:read` |
| GET | `/v1/streams/{name}/proofs/consistency?old=&new=` | `records:read` |
| GET | `/v1/streams/{name}/report` | `records:read` |
| GET | `/v1/keys` | public |

## Roadmap

Version 0.1, early. The cryptography and proofs are tested against an independent verifier, in Python and in the browser.

Coming next:

- Certified timestamps as a second kind of outside witness (RFC 3161)
- Signing keys held in secure cloud hardware (KMS/HSM)
- Faster proofs for very large logs (stored Merkle nodes)
- FHIR AuditEvent and Provenance export, for healthcare systems
- Per-customer signing keys

Tested on Linux, Windows and macOS, Python 3.10 to 3.13, on SQLite and Postgres, plus the Docker image.

## Development

```bash
pip install -e ".[dev]"
pytest                                                   # SQLite
VL_TEST_POSTGRES_URL=postgresql+psycopg://user:pass@localhost/postgres pytest   # also Postgres
```

## License

Apache-2.0. Copyright 2026 Piyush Patil. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
