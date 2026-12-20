# Verdictlog

[![tests](https://github.com/Patil1707/verdictlog/actions/workflows/tests.yml/badge.svg)](https://github.com/Patil1707/verdictlog/actions/workflows/tests.yml) [![license](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](https://github.com/Patil1707/verdictlog/blob/main/LICENSE) [![PyPI](https://img.shields.io/pypi/v/verdictlog.svg)](https://pypi.org/project/verdictlog/) [![npm](https://img.shields.io/npm/v/@verdictlog/client.svg)](https://www.npmjs.com/package/@verdictlog/client) ![python](https://img.shields.io/badge/python-3.10%2B-blue.svg) [![M8ven Score](https://m8ven.ai/badge/mcp/patil1707/verdictlog?variant=verified)](https://m8ven.ai/mcp/patil1707/verdictlog?s=readme)

**Prove what your AI did.** Verdictlog is an open-source, tamper-evident record of AI decisions. Every AI recommendation, human review and final decision is hash-chained, signed and committed to a Merkle log. Outside witnesses cosign it, so nobody can quietly rewrite history, including whoever runs the ledger.

Anyone can verify the records on their own machine, without trusting the server: with the command-line verifier or a standalone verify page, using keys they pinned or that the outside witness confirms.

![Verdictlog console: compliance findings, a case timeline, an inclusion proof and in-browser verification](https://raw.githubusercontent.com/Patil1707/verdictlog/main/docs/images/console.gif)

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
pip install verdictlog
verdictlog demo
```

That's all: no database, Docker or configuration. (If `verdictlog` isn't found after installing, run `python -m verdictlog demo`.)
The demo starts the ledger on port 8030 (or the next free port), plus a local outside witness that countersigns
every checkpoint, and prints a `verdictlog verify ...` command you can paste into another terminal to check the
logs yourself, witness included. Data lives in `./verdictlog-demo`; delete the folder to start fresh.

Your browser opens the console, already signed in, with two AI-assisted prior-authorization streams:

- `prior-auth`: a short synthetic story with one of each problem planted
- `ca-imr-cases`: **120 real California appeal cases** (health-plan denials that went to Independent Medical Review, from the [DMHC's open data](https://lab.data.ca.gov/dataset/independent-medical-review-imr-determinations-trend), CC BY). The case types and appeal outcomes are real (two in three of these denials were overturned); the AI recommendations, reviewers and review times are synthetic. See [verdictlog/demo_data/README.md](https://github.com/Patil1707/verdictlog/blob/main/verdictlog/demo_data/README.md).

You'll see:

- how often decisions were overturned on outside review (81 of the 120 real cases, 68%)
- compliance findings, such as a denial with no clinician or an 18-second "rubber stamp" review
- each case's timeline: what the AI proposed, who reviewed it and for how long, the final decision
- a **Verify in this browser** button that re-checks every hash, signature and Merkle root locally

### Try it with your own agent

With the demo running, [examples/my_agent.py](https://github.com/Patil1707/verdictlog/blob/main/examples/my_agent.py) plays the part of your integration:
it creates a `my-agent` stream, enrols a clinician with her own signing key, records five cases (a clean
denial, a denial with no clinician, a 20-second "rubber stamp", a clinician who overrules the AI, and a
review sent live that claims 8 minutes but took 3 seconds on the ledger's own clock), keeps the ledger's
signed receipt for every record, and prints what Verdictlog found:

```bash
set VL_API_KEY=vl_...        # the key the demo printed (PowerShell: $env:VL_API_KEY="vl_...")
python examples/my_agent.py
```

### A MedGemma 2 agent on the record

[examples/medgemma_prior_auth.py](https://github.com/Patil1707/verdictlog/blob/main/examples/medgemma_prior_auth.py) runs Google's open medical model
[MedGemma 2](https://research.google/blog/introducing-medgemma-2-our-most-capable-open-model-for-health-ai-developers/)
as a prior-authorization agent. It reads three synthetic requests through FHIR tools and recommends a decision for
each, citing the policy criteria. Every model call, tool call and recommendation is recorded as fingerprints, and
the record shows a clinician signing off on case A, overruling the AI on case B, and, on case C, a workflow that
lets the AI's denial through with no clinician. Verdictlog flags that last one. MedGemma's own usage policy rules
out automated decisions in healthcare and insurance.

```bash
python examples/medgemma_prior_auth.py --scripted   # no model needed: a scripted stand-in
ollama pull medgemma2 && pip install openai          # then the real model, run locally through Ollama:
python examples/medgemma_prior_auth.py
```

To see tampering caught, two scripts play a dishonest insider against the demo's database (each has `--undo`):

- [examples/insider_edit.py](https://github.com/Patil1707/verdictlog/blob/main/examples/insider_edit.py) rewrites a 35-second review as 6 minutes. The database
  refuses at first; the insider drops its guard, as a database owner can, and edits anyway. `verdictlog verify`,
  the console and the demo's self-check all report the record that no longer matches.
- [examples/insider_rewrite.py](https://github.com/Patil1707/verdictlog/blob/main/examples/insider_rewrite.py) is the smarter insider who also holds the ledger's
  signing key: it erases an embarrassing case (or `--mode edit` changes a signed review), then re-chains and
  re-signs every record and checkpoint, so all the ledger's signatures check again. The outside witness still
  catches it (`verdictlog verify --witness ...`), as do the running server's self-check, the doctor's own
  signature (`--mode edit`) and the senders' receipts. See [How tampering is caught](#how-tampering-is-caught).

## Log decisions from your agent

```python
from verdictlog.client import Verdictlog, Fingerprinter

vl = Verdictlog(api_key="vl_...", base_url="http://localhost:8030")
fp = Fingerprinter(secret=MY_32_BYTE_SECRET)  # keep this secret on your side

vl.log(
    "prior-auth",
    {
        "type": "decision.proposed",
        "subject": "case-8812",  # a pseudonymous reference, never a name
        "actor": {"type": "ai", "id": "pa-agent", "model": "pa-model", "model_version": "2.4"},
        "outcome": "deny",
        "policy": {"id": "LS-MRI", "version": "3"},
        "confidence": "0.88",
        "evidence": {"clinical_inputs": fp.digest(chart_text)},  # fingerprint, not the data
    },
)
```

Retries are safe: each call carries an idempotency key. Use `log_batch` for up to 500 events at once.

Pass a purpose to keep fingerprints of different kinds of data unlinkable: `fp.digest(member_id, "member_id")` and `fp.digest(member_id, "claim_id")` use different keys derived from your secret (HKDF-SHA256), so the same value gives different fingerprints in different fields.

### Record which model weights decided

`model_version` is a label anyone can type: a fine-tune or a swapped file can keep it. Add the weights' SHA-256 and
the record shows the exact model that decided:

```bash
verdictlog model-digest ./models/medgemma-2-e4b-it     # a model folder or file: prints sha256:...
verdictlog model-digest --ollama medgemma2             # a model pulled into Ollama
```

```python
from verdictlog.weights import weights_digest
WEIGHTS = weights_digest("./models/medgemma-2-e4b-it")  # once, at startup: hashing large weights takes a while

"actor": {"type": "ai", "id": "pa-agent", "model": "medgemma2", "model_version": "e4b", "model_digest": WEIGHTS},
```

The integrations below take `model_digest=` too (`--model-digest` for the MCP commands). The console shows each
decision's digest, and the report lists the weights used under every model version and flags **"Same model version,
different weights"** when one label covers more than one digest.

## Record agents automatically

### LangChain / LangGraph

```bash
pip install "verdictlog[langchain]"
```

```python
from verdictlog.client import Verdictlog, Fingerprinter
from verdictlog.integrations.langchain import VerdictlogCallbackHandler

handler = VerdictlogCallbackHandler(
    Verdictlog(api_key="vl_...", base_url="http://localhost:8030"),
    stream="support-agent",
    agent_id="support-agent",
    fingerprinter=Fingerprinter(MY_32_BYTE_SECRET),
    fail_closed=True,  # a tool does not run if its request can't be recorded
)
agent.invoke({"messages": [...]}, config={"callbacks": [handler]})
```

Every tool call is logged as `action.requested` before it runs and `action.executed` after it returns. Every model call is logged with its model name. Arguments, results, prompts and responses are stored only as fingerprints.

### OpenAI Chat Completions

```bash
pip install "verdictlog[openai]"   # or: pip install openai
```

```python
from openai import OpenAI
from verdictlog.client import Verdictlog, Fingerprinter
from verdictlog.integrations.openai import VerdictlogOpenAI

vl = VerdictlogOpenAI(
    OpenAI(),
    Verdictlog(api_key="vl_...", base_url="http://localhost:8030"),
    stream="support-agent",
    agent_id="support-bot",
    fingerprinter=Fingerprinter(MY_32_BYTE_SECRET),
    fail_closed=True,
)
resp = vl.chat.completions.create(
    model="gpt-4.1-mini",
    messages=[{"role": "user", "content": "Refund order A1"}],
    tools=[...],
    subject="case-8812",
)
# After the model requests tools:
tool_msgs = vl.run_tools(resp, {"refund": lambda order_id, amount: f"ok {order_id}"})
```

### CrewAI

```bash
pip install "verdictlog[crewai]"   # or: pip install crewai
```

```python
from verdictlog.integrations.crewai import VerdictlogCrewRecorder

rec = VerdictlogCrewRecorder(
    Verdictlog(api_key="vl_...", base_url="http://localhost:8030"),
    stream="claims-crew",
    subject="case-8812",
    fingerprinter=Fingerprinter(MY_32_BYTE_SECRET),
)
crew = Crew(agents=[...], tasks=[...], step_callback=rec.step_callback, task_callback=rec.task_callback)
crew.kickoff(inputs={...})
```

### OpenAI Agents SDK

```bash
pip install "verdictlog[agents]"
```

```python
from agents import Agent, Runner
from verdictlog.integrations.openai_agents import VerdictlogRunHooks

hooks = VerdictlogRunHooks(
    Verdictlog(api_key="vl_...", base_url="http://localhost:8030"),
    stream="support-agent",
    subject="case-8812",
    fingerprinter=Fingerprinter(MY_32_BYTE_SECRET),
    fail_closed=True,
)
result = await Runner.run(agent, "Refund order A1", hooks=hooks)
```

### FastAPI middleware

```python
from verdictlog.integrations.fastapi import VerdictlogMiddleware

app.add_middleware(
    VerdictlogMiddleware,
    client=Verdictlog(api_key="vl_...", base_url="http://localhost:8030"),
    stream="api-actions",
    paths=["/v1/tools/"],
    fingerprinter=Fingerprinter(MY_32_BYTE_SECRET),
)
```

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

This works in Claude Desktop, Cursor and any other MCP client (`pip install "verdictlog[mcp]"`). With `--fail-closed`, a call that can't be recorded is refused, so nothing the agent does is off the record. The agent can't edit what was logged.

There is also an MCP server that gives an agent tools to log its own decisions and check the record (`record_decision`, `compliance_report`, `verify_log`):

```json
{"command": "verdictlog", "args": ["mcp-server", "--stream", "prior-auth", "--agent-id", "pa-agent",
 "--model", "claude", "--model-version", "2026-06"], "env": {"VL_API_KEY": "vl_..."}}
```

## Verify independently

First pin the ledger's public keys, confirmed by the outside witness, so the ledger can't vouch for itself. Then verify with them:

```bash
verdictlog pin-keys --base http://localhost:8030 --out ledger_keys.json --witness https://witness.example
verdictlog pin-keys --base https://witness.example --out witness_keys.json
verdictlog verify --base http://localhost:8030 --stream prior-auth --api-key vl_... --org acme-health \
    --keys ledger_keys.json --witness-keys witness_keys.json --min-cosignatures 1 \
    --state verify-state.json --witness https://witness.example
```

Where the keys come from matters as much as the checks:

| Keys | What a pass proves |
|---|---|
| `--keys` pinned earlier (`pin-keys`) | The records were signed by the keys you saved, or by keys their signed key changes lead to |
| No `--keys`, with `--witness` | The records were signed by keys the witness was set up to trust, by a separate party |
| Neither | Only that the ledger is consistent with itself (the verifier warns) |

When the ledger changes its signing key (`verdictlog rotate-signing-key`), it publishes a key-change statement signed by the old key and the new one. Verifiers, witnesses and `pin-keys` accept a new key only through such a chain from a key they already trust, and refuse a key that was swapped or that nobody vouched for. A key that signed two different successors is treated as compromised.

**In a browser.** `verdictlog verify-page --out verify.html` writes a standalone verify page: one file, opened from your own computer, so none of its code comes from the ledger being checked. It runs the same checks as the CLI, including witness cosignatures and the witness's copy of the log, and can save the keys it used for next time. The ledger must allow it to read (`VL_CORS_ORIGINS`). The console's own Verify tab is a convenience for staff, not an audit: its code is served by the ledger it checks.

This checks that every record and checkpoint belongs to the org and stream you asked for, then every record's hash, chain link and signature, each reviewer's signature against their enrolled key, the checkpoint signature and Merkle root, and the outside witness cosignatures. It fails if anything was altered or if no trusted witness cosigned.

A log that quietly drops its newest records is still valid on its own, so tell the verifier what it saw before: `--state` remembers the size and root of each run (the next run must extend them), and `--witness` requires everything that witness cosigned. An empty stream fails unless you pass `--allow-empty`. Network or server errors exit with code 2 and a plain message.

If your system kept the ledger's signed receipts (the Python client's `receipts="receipts.jsonl"` option),
check that the log still holds every record the ledger signed for you, unchanged:

```bash
verdictlog verify-receipts --base http://localhost:8030 --api-key vl_... --receipts receipts.jsonl --keys ledger_keys.json
```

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
| `VL_DATABASE_URL` | `sqlite:///./data/verdictlog.db` | SQLite or Postgres (`pip install "verdictlog[postgres]"`) |
| `VL_KEYS_DIR` | `./data/verdictlog_keys` | Ed25519 signing keys (rotate with `verdictlog rotate-signing-key`) |
| `VL_SIGNING_KEYS` | (none) | Signing keys held in a KMS instead, oldest first, e.g. `awskms:///alias/verdictlog` (`pip install "verdictlog[aws]"`). The private key never leaves the KMS; moving from file keys is a signed key change |
| `VL_ORG_SIGNING_KEYS` | (none) | Per-customer keys held in the customer's own KMS, as JSON: `{"acme": ["awskms:///arn:aws:kms:..."]}`. Or give an org a file key with `verdictlog create-org-key acme` |
| `VL_TIMESTAMP_URLS` | (none) | RFC 3161 timestamp authorities that timestamp every checkpoint, e.g. `https://freetsa.org/tsr` (`pip install "verdictlog[timestamps]"`) |
| `VL_TIMESTAMP_ROOTS` | (none) | PEM file of those authorities' root certificates; if set, each token's signature and certificate chain is checked before it is kept |
| `VL_LOG_ORIGIN` | `localhost` | This deployment's public name, included in every checkpoint |
| `VL_CHECKPOINT_INTERVAL_SECONDS` | `60` | How often to sign a checkpoint and retry witnesses when idle (`0` turns the background checkpointer off) |
| `VL_CHECKPOINT_DELAY_SECONDS` | `2` | After new records arrive, checkpoint them and ask the witnesses within this many seconds |
| `VL_SELF_CHECK_INTERVAL_SECONDS` | `300` | How often the server re-verifies every stream and alerts on failure (`0` turns it off) |
| `VL_ALERT_WEBHOOK_URL` | (none) | Gets a JSON POST (`integrity.failed` / `integrity.restored`, with a Slack-style `text`) when a self-check fails or recovers |
| `VL_ALERT_WEBHOOK_SECRET` | (none) | If set, alerts carry `X-Verdictlog-Signature: sha256=<HMAC of the body>` |
| `VL_WITNESS_URLS` | (none) | Comma-separated outside witnesses |
| `VL_WITNESS_KEYS` | (none) | Witness public keys (hex, comma-separated) to check cosignatures against; later witness keys are followed through the witness's signed key changes. Without them each witness's published key is used. Invalid cosignatures are never stored |
| `VL_CORS_ORIGINS` | (none) | Web origins that may read the API (GET only, with an API key), such as a hosted standalone verify page; `*` for a page opened from a file. Bearer keys only, no cookies |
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
- trusts a new ledger key only through the ledger's signed key changes, and publishes the ledger keys it trusts at `GET /v1/keys`, so verifiers can confirm a ledger's keys with a second party

To run one for other people, with HTTPS and backups, see [docs/WITNESS.md](https://github.com/Patil1707/verdictlog/blob/main/docs/WITNESS.md) and [`deploy/witness/`](https://github.com/Patil1707/verdictlog/tree/main/deploy/witness).

### Certified timestamps

Set `VL_TIMESTAMP_URLS` and each checkpoint is also sent to RFC 3161 timestamp authorities, which sign its hash with their own clock. Records in a timestamped checkpoint can't be backdated past that time, even by whoever runs the log. Verify the tokens independently:

```bash
verdictlog verify ... --tsa-roots tsa-roots.pem --min-timestamps 1
```

Tested against FreeTSA, DigiCert and Sectigo.

### Per-customer signing keys

`verdictlog create-org-key acme` (or `VL_ORG_SIGNING_KEYS` for a key in the customer's own KMS) gives an org its own signing key: its records are signed with it, while checkpoints stay signed by the log. The customer pins their key (`verdictlog org-keys acme --out acme-keys.json`, or straight from their KMS) and verifies with `--org-keys acme-keys.json`; from the first record their key signed, a record signed with any other key, including the operator's, fails.

## Compliance profiles

`us.prior_auth.v1` is the **community baseline** for AI-assisted prior authorization. It has four starter checks:
- a denial not decided by a licensed clinician
- a denial reviewed by a non-clinician
- a clinician agreeing with an AI denial in under 60 seconds
- a member who was never notified

Use it for testing, demos and self-hosting. It isn't mapped to a specific state law and isn't legal advice.

`us.prior_auth.v2` keeps those checks (the short-review check now counts clinicians only, and is a signal to look closer, not a verdict) and adds **proof of clinical review**: see the next section.

Rule packs that track individual state and federal requirements as they change, such as California SB 1120, are maintained separately and plug in as installable packages. See [docs/RULE_PACKS.md](https://github.com/Patil1707/verdictlog/blob/main/docs/RULE_PACKS.md) to write your own, and run `verdictlog profiles` to list what's installed.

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
- From your own app: `POST /v1/streams/{name}/events/prepare` with the draft review returns the normalized event and its challenge. Recompute the challenge, show the reviewer the decision, call `navigator.credentials.get` with it, then post the event with an `attestation` of `alg: "webauthn"` (see the [spec](https://github.com/Patil1707/verdictlog/blob/main/docs/SPEC.md)).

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
vl.log(
    "prior-auth",
    evidence_viewed_event(
        "case-8812",
        "ph-101",
        "physician",
        {"clinical_notes": fp.digest(notes, "clinical_notes")},
        duration_ms=240_000,
    ),
)
vl.log(
    "prior-auth",
    key.sign(
        {
            "type": "decision.reviewed",
            "subject": "case-8812",
            "outcome": "deny",
            "duration_ms": 410_000,
            "occurred_at": "2026-12-11T15:04:05Z",
            "actor": {"type": "human", "id": "ph-101", "role": "physician"},
        },
        org="acme-health",
        stream="prior-auth",
    ),
)
```

`us.prior_auth.v2` only counts a clinical review that agrees with the final denial (a signed "approve" never covers a "deny"). It flags a denial when that review is **unsigned**, the reviewer had **no current NPI check**, **no current licence check** (in the case's state, when the decision carries `attrs.jurisdiction`), or **opened no evidence** first; when the denial was **finalized against the clinician's last review**; when **no review time** was recorded; and when an event was **recorded more than 48 hours after it says it happened** (a late batch, or backdating: the ledger can vouch only for when it received each event). A short review is reported as a signal to look closer, not as proof of a bad review.

Limits, stated plainly:
- Passkeys: ES256 and EdDSA are supported (RS256 is not). The signature counter isn't checked, because synced passkeys report zero. Enrollment records the key the browser reported (attestation "none"); it's vouched for by whoever holds `reviewers:admin`, not by the authenticator's maker.
- Licence checks are as good as the source you record. Verdictlog stores who checked, where, when and a fingerprint of the board's record; it doesn't scrape state boards for you.
- Evidence-viewed records show what the reviewer's software reported opening. They're as good as the integration that sends them.

## How tampering is caught

Nothing that records data can be made impossible to change: whoever runs the servers can always change
bytes. The goal is that **no single party can change history, or lie, without leaving evidence**.

| Attempt | What catches it |
|---|---|
| Someone edits or deletes a record in the database | The database refuses (append-only triggers). An owner who drops them still breaks the record's hash and signature: `verdictlog verify`, the console and the server's self-check report it |
| An insider rewrites history **and** re-signs it with the ledger's own key | The outside witness: it kept its own copy of each checkpoint, and keeps the log's own signed checkpoints as proof if the log changes its story. Also the senders' receipts, the server's self-check while it keeps running, and reviewers' signatures, which only the reviewer can make |
| Recent records dropped before a witness saw them | Checkpoints follow new records within seconds (`VL_CHECKPOINT_DELAY_SECONDS`), and every write returns a signed receipt the sender keeps |
| A system claims a longer review than took place | Send events as they happen: the ledger times the review on its own clock (first evidence view to review) and flags claims more than a minute longer (`review_time_unsupported`) |
| The ledger serves a fake key to vouch for forged records | Keys pinned earlier, or confirmed by the witness; new keys only through signed key changes |
| A compromised server serves a verify page that lies | Use the standalone verify page or the CLI, whose code doesn't come from the ledger |
| A system leaves a case out entirely | Not detectable from the log alone; compare the case list from the system of record with the ledger: [`verdictlog completeness`](#completeness-catch-omitted-cases) |

For production, run the witness at a different organisation, run the server as a database role that can
only insert (see [docs/HARDENING.md](https://github.com/Patil1707/verdictlog/blob/main/docs/HARDENING.md)), and alert on the self-check.

## Security

- API keys are stored hashed, scoped by permission and limited per minute (shared across processes on Postgres).
- Event fields are strictly validated: unknown fields, impossible dates, dates in the future and invalid Unicode are rejected, as is free text where a reference is expected.
- Obvious personal data is refused: `attrs` named like personal fields (`patient_name`, `dob`, `address`, `phone`, `email`, `mrn`…) and email addresses, social security numbers and phone numbers in any text field. This is a guard against mistakes. It can't recognise every name, so integrations must still send only pseudonymous references and fingerprints.
- Verifiers trust keys you pinned or that the witness confirms, and follow key changes only through statements signed by the old and the new key. The browser checks fail closed (an unknown key or bad signature is a failure, not "can't check"). The console's Verify tab is a staff convenience; audits use the standalone verify page or the CLI, whose code doesn't come from the ledger.
- Error responses never repeat what was sent, so a refused record can't copy personal data into the sender's logs.
- The witness keeps evidence only of what the log's own signatures prove, so nobody can plant false fork or rollback alarms.
- Sealed history is append-only in the database itself: triggers refuse UPDATE, DELETE and TRUNCATE of records, stored Merkle nodes, cosignatures, timestamps and checkpoints, and `verdictlog db app-grants` prints a least-privilege role for the server that can't remove them.
- The server re-verifies every stream on a schedule and raises an alarm (log and signed webhook) if one fails, including a log rewritten and re-signed since its last check.
- Signing keys are written owner-only (0600, in a 0700 folder), or held in AWS KMS (FIPS 140-3 validated HSMs) so nobody can copy them. A KMS signature is checked against the key's public key before it is used.
- Requests over `VL_MAX_BODY_BYTES` are refused before being read.
- The console is served with a strict Content-Security-Policy and can't be framed.
- Run the server behind HTTPS (a reverse proxy or your hosting provider): it doesn't terminate TLS itself.

Report vulnerabilities privately as described in [SECURITY.md](https://github.com/Patil1707/verdictlog/blob/main/SECURITY.md). What the software records and where data goes is set out in [PRIVACY.md](https://github.com/Patil1707/verdictlog/blob/main/PRIVACY.md).

## How it works

| Layer | Standard |
|---|---|
| Record format | Canonical JSON with no floats or integers beyond 2^53 (a strict subset of RFC 8785) |
| Per-record integrity | SHA-256 hash chain plus an Ed25519 signature per record, with key IDs and rotation |
| Log | RFC 6962 / 9162 Merkle tree with signed checkpoints, inclusion proofs and consistency proofs (the Certificate Transparency design); stored subtree hashes keep roots and proofs at O(log n) reads |
| Witnessing | Cosigning witnesses in the transparency-log model (as in Sigsum and C2SP tlog-witness) |
| Timestamps | RFC 3161 time-stamp tokens on checkpoints, from any timestamp authority |
| Key custody | Files, or AWS KMS Ed25519 keys named by URI (`awskms:///...`, the form Sigstore uses); per-customer keys |
| Reviewer signatures | W3C WebAuthn passkeys (ES256, EdDSA) bound to the exact decision, or Ed25519 |
| Privacy | No personal data in events; HMAC-SHA256 fingerprints made client-side, with a separate HKDF-derived key per purpose |
| Schema changes | Alembic migrations, checked against the models in CI on SQLite and Postgres |
| Event spec | [`verdictlog.event/v1`](https://github.com/Patil1707/verdictlog/blob/main/docs/SPEC.md) with industry profiles (`generic.v1`, `us.prior_auth.v1`, `us.prior_auth.v2`) |
| Rule packs | Installable plug-ins with versions and legal references ([docs/RULE_PACKS.md](https://github.com/Patil1707/verdictlog/blob/main/docs/RULE_PACKS.md)) |

Read the full [specification](https://github.com/Patil1707/verdictlog/blob/main/docs/SPEC.md).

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
| GET | `/v1/integrity` (and POST `/v1/integrity/check` to run it now) | `records:read` |
| GET | `/v1/keys`, `/healthz` (includes the self-check verdict) | public; with an API key, `/v1/keys` also lists that org's own keys |

## Case evidence packs

Export one case for an auditor (timeline, compliance findings, Merkle inclusion proofs):

```bash
verdictlog case show   --base http://localhost:8030 --api-key vl_... --stream prior-auth --subject case-8812
verdictlog case export --base http://localhost:8030 --api-key vl_... --stream prior-auth --subject case-8812 \
    --out case-8812.json
# or a small folder: --format dir --out ./case-8812/
# or FHIR R4 AuditEvent + Provenance Bundle:
verdictlog case export --stream prior-auth --subject case-8812 --format fhir --out case-8812.fhir.json \
    --base http://localhost:8030 --api-key vl_...
```

The FHIR Bundle is for interoperability with healthcare systems. Cryptographic verification still uses the JSON evidence pack and `verdictlog verify`.

## Completeness (catch omitted cases)

A log can't prove what was never written. Compare your system-of-record case list to the ledger:

```bash
verdictlog completeness --stream prior-auth --expected-file cases.txt \
    --base http://localhost:8030 --api-key vl_...
# cases.txt: one subject id per line (or a JSON list)
```

Exit code `1` if any expected subject is missing.

## Open source vs commercial

Verdictlog is one product with an open core. This repository is its proof layer: the ledger, the verifiers, the witness and the adapters, open so that anyone can check the records without trusting whoever runs them. A commercial product is in development on top of it: a prior-authorization review desk where AI prepares each case and a licensed clinician decides, with maintained state rule packs, a hosted ledger and managed witnesses. It is not available yet. See [docs/OPEN_SOURCE.md](https://github.com/Patil1707/verdictlog/blob/main/docs/OPEN_SOURCE.md) for what stays open.

## CI verification

Pin keys once, then verify a stream on a schedule from GitHub Actions ([`action/`](https://github.com/Patil1707/verdictlog/tree/main/action)):

```yaml
- uses: Patil1707/verdictlog/action@main
  with:
    base-url: ${{ secrets.VL_BASE_URL }}
    stream: prior-auth
    api-key: ${{ secrets.VL_API_KEY }}
    witness-url: ${{ secrets.VL_WITNESS_URL }}
    min-cosignatures: "1"
```

## More languages and packs

| Path | What |
|---|---|
| [`clients/typescript/`](https://github.com/Patil1707/verdictlog/tree/main/clients/typescript) | Node 18+ client (`log`, `report`, `Fingerprinter`): `npm install @verdictlog/client` |
| [`examples/rulepacks/lending/`](https://github.com/Patil1707/verdictlog/tree/main/examples/rulepacks/lending) | Community profile `us.lending.adverse_action.v1` |
| [`examples/rulepacks/hiring/`](https://github.com/Patil1707/verdictlog/tree/main/examples/rulepacks/hiring) | Community profile `us.hiring.screening.v1` |
| [`deploy/helm/verdictlog/`](https://github.com/Patil1707/verdictlog/tree/main/deploy/helm/verdictlog) | Helm chart (ledger + witness + Postgres) |
| [`deploy/witness/`](https://github.com/Patil1707/verdictlog/tree/main/deploy/witness) | A public witness with HTTPS (Docker Compose + Caddy), see [docs/WITNESS.md](https://github.com/Patil1707/verdictlog/blob/main/docs/WITNESS.md) |
| [`verdictlog/integrations/openai.py`](https://github.com/Patil1707/verdictlog/blob/main/verdictlog/integrations/openai.py) | OpenAI Chat Completions wrapper |
| [`verdictlog/integrations/openai_agents.py`](https://github.com/Patil1707/verdictlog/blob/main/verdictlog/integrations/openai_agents.py) | OpenAI Agents SDK RunHooks |
| [`verdictlog/integrations/crewai.py`](https://github.com/Patil1707/verdictlog/blob/main/verdictlog/integrations/crewai.py) | CrewAI step/task callbacks |
| [`verdictlog/integrations/fastapi.py`](https://github.com/Patil1707/verdictlog/blob/main/verdictlog/integrations/fastapi.py) | FastAPI HTTP recording middleware |
| [`docs/RULE_PACKS.md`](https://github.com/Patil1707/verdictlog/blob/main/docs/RULE_PACKS.md) | How to publish your own compliance profiles |
| [`docs/OPEN_SOURCE.md`](https://github.com/Patil1707/verdictlog/blob/main/docs/OPEN_SOURCE.md) | What to open vs keep commercial |

To try the example rule packs, from a clone of this repository:

```bash
pip install -e examples/rulepacks/lending
pip install -e examples/rulepacks/hiring
verdictlog profiles
```

## Roadmap

Version 0.2, early. The cryptography and proofs are tested against an independent verifier, in Python and in the browser.

Coming next:

- A public witness run by an independent organisation
- More key stores: Google Cloud KMS, Azure Key Vault and PKCS#11 HSMs (they plug into `verdictlog.kms`)
- A completeness report: compare case counts with claims systems and the prior-auth metrics payers publish

Tested on Linux, Windows and macOS, Python 3.10 to 3.13, on SQLite and Postgres, plus the Docker image.

## Development

See [CONTRIBUTING.md](https://github.com/Patil1707/verdictlog/blob/main/CONTRIBUTING.md). In short:

```bash
pip install -e ".[dev]"
pytest                                                   # SQLite
VL_TEST_POSTGRES_URL=postgresql+psycopg://user:pass@localhost/postgres pytest   # also Postgres
```

## License

Apache-2.0. Copyright 2026 Piyush Patil. See [LICENSE](https://github.com/Patil1707/verdictlog/blob/main/LICENSE) and [NOTICE](https://github.com/Patil1707/verdictlog/blob/main/NOTICE).
