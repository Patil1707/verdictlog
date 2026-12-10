# ProofLedger

[![tests](https://github.com/Patil1707/proofledger/actions/workflows/tests.yml/badge.svg)](https://github.com/Patil1707/proofledger/actions/workflows/tests.yml) [![license](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE) ![python](https://img.shields.io/badge/python-3.10%2B-blue.svg)

**Prove what your AI did.** ProofLedger is an open-source, tamper-evident record of AI decisions. Every AI recommendation, human review and final decision is hash-chained, signed and committed to a Merkle log. Outside witnesses cosign it, so nobody can quietly rewrite history, including whoever runs the ledger.

Anyone can verify the records on their own machine, in a browser or with the CLI, without trusting the server.

```
 your AI agent ──► ProofLedger ──► signed checkpoints ──► outside witness cosigns
                       │
                       └──► auditor / regulator / customer verifies independently
```

## Why

AI agents now approve claims, screen applicants, move money and send emails. When something goes wrong, people ask:

- Did the AI decide, or did a human?
- Which model and policy version was used?
- Can you prove the log wasn't edited afterwards?

Ordinary logs can be edited by anyone with database access. ProofLedger records can't be changed without detection.

## 5-minute quickstart

```bash
pip install -e ".[server]"        # from a clone of this repo
proofledger demo                  # sample data + web console
```

Open the printed URL and paste the printed API key. You'll see:

- an AI-assisted prior-authorization stream (synthetic data)
- compliance findings, such as a denial with no clinician or an 18-second "rubber stamp" review
- a **Verify in this browser** button that re-checks every hash, signature and Merkle root locally

## Log decisions from your agent

```python
from proofledger.client import ProofLedger, Fingerprinter

pl = ProofLedger(api_key="pl_...", base_url="http://localhost:8030")
fp = Fingerprinter(secret=MY_32_BYTE_SECRET)          # keep this secret on your side

pl.log("prior-auth", {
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

## Verify independently

```bash
proofledger verify --base http://localhost:8030 --stream prior-auth --api-key pl_... \
    --keys ledger_keys.json --witness-keys witness_keys.json --min-cosignatures 1
```

This checks every record's hash, chain link and signature, the checkpoint signature and Merkle root, and the outside witness cosignatures. It fails if anything was altered or if no trusted witness cosigned.

## Run it for real

```bash
proofledger create-org acme "Acme Health"
proofledger create-stream acme prior-auth --profile us.prior_auth.v1
proofledger create-key acme --scopes events:write records:read checkpoints:write
proofledger serve --port 8030
```

Settings come from environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `PL_DATABASE_URL` | `sqlite:///./data/proofledger.db` | SQLite or Postgres (`pip install -e ".[postgres]"`) |
| `PL_KEYS_DIR` | `./data/proofledger_keys` | Ed25519 signing keys (rotate with `proofledger rotate-signing-key`) |
| `PL_LOG_ORIGIN` | `localhost` | This deployment's public name, included in every checkpoint |
| `PL_CHECKPOINT_INTERVAL_SECONDS` | `60` | How often to sign a new checkpoint |
| `PL_WITNESS_URLS` | (none) | Comma-separated outside witnesses |
| `PL_RATE_LIMIT_PER_MINUTE` | `1200` | Per API key |

### Outside witness

Run a witness on separate infrastructure, ideally operated by another party such as a customer, auditor or insurer:

```bash
proofledger witness --trust <ledger public key hex> --port 8040
export PL_WITNESS_URLS=http://witness-host:8040
```

The witness:

- cosigns a checkpoint only with a consistency proof that the log only grew
- refuses rollbacks and forks, and keeps them as evidence at `GET /v1/evidence`

## How it works

| Layer | Standard |
|---|---|
| Record format | Canonical JSON with no floats (a strict subset of RFC 8785) |
| Per-record integrity | SHA-256 hash chain plus an Ed25519 signature per record, with key IDs and rotation |
| Log | RFC 6962 / 9162 Merkle tree with signed checkpoints, inclusion proofs and consistency proofs (the Certificate Transparency design) |
| Witnessing | Cosigning witnesses in the transparency-log model (as in Sigsum and C2SP tlog-witness) |
| Privacy | No personal data in events; HMAC-SHA256 fingerprints made client-side |
| Event spec | [`proofledger.event/v1`](docs/SPEC.md) with industry profiles (`generic.v1`, `us.prior_auth.v1`) |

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

## Status

Version 0.1, early. The cryptography and proofs are tested against an independent verifier, in Python and in the browser.

Not yet done:

- a Postgres CI run and Alembic migrations
- RFC 3161 timestamping as a second witness type
- KMS/HSM key storage
- stored Merkle nodes for very large streams
- a Docker image for the service

## Development

```bash
pip install -e ".[server,dev]"
pytest
```

## License

Apache-2.0. Copyright 2026 Piyush Patil. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
