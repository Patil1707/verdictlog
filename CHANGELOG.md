# Changelog

All notable changes to this project are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [semantic versioning](https://semver.org/).

## [Unreleased]

## [0.2.2] - 2026-12-19

### Added

- `verdictlog --version`.

### Changed

- The README installs extras from PyPI (`pip install "verdictlog[langchain]"`) and uses absolute links, so the PyPI and npm pages show its images and links.
- Dependabot also updates the TypeScript client's dependencies.

## [0.2.1] - 2026-12-19

### Changed

- The TypeScript client is published to npm as [`@verdictlog/client`](https://www.npmjs.com/package/@verdictlog/client); releases publish it from GitHub Actions with trusted publishing and provenance.
- Publishing to PyPI and npm now waits for a maintainer's approval in GitHub Actions.
- The release steps in CONTRIBUTING.md list every file that carries the version.

## [0.2.0] - 2026-12-19

### Added

- Signing keys held in AWS KMS: `VL_SIGNING_KEYS=awskms:///<key ARN or alias>` (the URI form Sigstore's cosign uses; extra `aws`). Plain Ed25519 (`ED25519_SHA_512`, raw message), so verifiers and the record format are unchanged; every KMS signature is checked against the key's public key before use. Moving from file keys to KMS is a signed key change. `VLW_SIGNING_KEYS` does the same for a witness. Other key stores plug in through `verdictlog.kms.register_scheme`. `verdictlog signing-keys` shows where each key is held. Checked against the AWS SDK's own request and response models; not yet run against a live AWS account in CI.
- RFC 3161 certified timestamps on checkpoints: `VL_TIMESTAMP_URLS` and `VL_TIMESTAMP_ROOTS` (extra `timestamps`, using `rfc3161-client`). Requests carry a nonce and ask for the TSA's certificate; replies are checked (status, message imprint, nonce and, with roots, the signature and certificate chain) before they are stored in a new insert-only `timestamps` table (migration 0004). A TSA that is down doesn't stop checkpoints and is retried. `verdictlog verify --tsa-roots roots.pem --min-timestamps N` checks the tokens independently. Works with FreeTSA, DigiCert and Sectigo, including tokens whose certificate set isn't in DER order. Spec section 3.3.
- Per-customer signing keys: `verdictlog create-org-key <org>` or `VL_ORG_SIGNING_KEYS` (a key in the customer's own KMS) gives an org its own key, which signs its records; checkpoints stay signed by the log. `verdictlog org-keys <org>` writes a pin file, `verdictlog rotate-signing-key --org <org>` rotates it, and `verdictlog verify --org-keys` / `verify-receipts --org-keys` require that, from the first record the org's key signed, every record is signed by it. The self-check enforces the same rule and refuses a record signed with another org's key. With an API key, `GET /v1/keys` also lists the caller's org keys and `org_rotations`. Spec section 3.2.
- Stored Merkle nodes: hashes of perfect subtrees are written as records are appended (migration 0003 fills them in for existing logs), so checkpoints and proofs read O(log n) rows instead of every record. The self-check recomputes them; a missing node is rebuilt from the records with a warning.
- [docs/WITNESS.md](docs/WITNESS.md) and [`deploy/witness/`](deploy/witness/): run a public witness with HTTPS (Docker Compose + Caddy), backups, key custody and alerting. `verdictlog witness --trust-file` reads the logs to trust from a file.
- TypeScript client: tests (`node --test`) against fingerprint vectors made by the Python client, CI on Node 18, 20 and 22, and an npm release job with trusted publishing and provenance.
- `verdictlog case show` / `verdictlog case export`: portable evidence packs (timeline, findings, inclusion proofs) for one subject; also `Verdictlog.case_pack()` in the Python client.
- FHIR R4 export: `verdictlog case export --format fhir` writes an AuditEvent + Provenance Bundle (`verdictlog.fhir`). Verdictlog's own code systems and extensions use the namespace `https://github.com/Patil1707/verdictlog/fhir/` (`verdictlog.fhir.NS`).
- GitHub Action at [`action/`](action/) to verify a stream from CI (optional witness cosignatures + verify-state artifact).
- TypeScript client skeleton at [`clients/typescript/`](clients/typescript/) (`@verdictlog/client`).
- Community lending rule pack example at [`examples/rulepacks/lending/`](examples/rulepacks/lending/) (`us.lending.adverse_action.v1`).
- Helm chart at [`deploy/helm/verdictlog/`](deploy/helm/verdictlog/) for ledger + witness + optional Postgres.
- OpenAI Chat Completions integration (`verdictlog.integrations.openai`, extra `openai`).
- OpenAI Agents SDK RunHooks (`verdictlog.integrations.openai_agents`, extra `agents`).
- CrewAI step/task/tool integration (`verdictlog.integrations.crewai`, extra `crewai`).
- FastAPI/Starlette recording middleware (`verdictlog.integrations.fastapi`).
- `verdictlog completeness`: compare expected case IDs (or counts) against the ledger.
- Community hiring rule pack (`examples/rulepacks/hiring`, `us.hiring.screening.v1`).
- Guidance on open-source vs commercial split ([docs/OPEN_SOURCE.md](docs/OPEN_SOURCE.md)).
- MCP tool annotations on the Verdictlog MCP server: `compliance_report` and `verify_log` are marked read-only; `record_decision` is marked append-only (not read-only, not destructive, not idempotent). All three are closed-world.
- [PRIVACY.md](PRIVACY.md): what the software records, where data goes, and retention.
- Model digests: `actor.model_digest` (`sha256:...`) records the exact weights behind an AI decision. `verdictlog.weights` and `verdictlog model-digest` compute it for a model file, a folder (a manifest of every file, including tokenizer and chat template) or a model in Ollama. The Recorder, the OpenAI, OpenAI Agents, LangChain and CrewAI integrations and the MCP server and proxy (`--model-digest`) take it; the report lists digests per model version and flags 'Same model version, different weights'; the console shows them. Spec section 1.2.
- [examples/medgemma_prior_auth.py](examples/medgemma_prior_auth.py): a MedGemma 2 prior-authorization agent (via Ollama, or `--scripted` with no model) reading synthetic FHIR records through tools, with every call, recommendation and clinician sign-off recorded; an unreviewed AI denial is flagged.

### Fixed

- TypeScript client: fingerprints of nested objects and of non-ASCII text now match the Python client's (they didn't before), and 4xx errors are no longer retried.
- OpenAI integration: with `fail_closed=True`, a tool call that could not be recorded now raises `RecordingError` instead of going ahead unrecorded.
- MCP proxy: when the upstream server itself fails (not a tool error), the failure is recorded as `action.executed` with outcome `error`.
- An API key whose organisation no longer exists no longer authenticates, and checkpointing skips streams without an organisation.
- `verdictlog verify` closes the key, witness and state files it reads.

### Changed

- CI now runs Ruff (lint and format), mypy, Bandit and a coverage floor; the code base passes all of them.
- The least-privilege app role (`verdictlog db app-grants`) now covers `merkle_nodes` and `timestamps` (insert and read only). Re-run it after upgrading.
- `KeyRing` keys expose `.signer` (with `sign()` and `public_raw`) instead of `.private`.

## [0.1.0] - 2026-12-11

First public version.

### Added

- Hash-chained, Ed25519-signed decision records with RFC 6962 Merkle checkpoints.
- Outside witness service: cosigns checkpoints, checks consistency, and keeps signed evidence of forks and rollbacks.
- Command-line verifier (`verdictlog verify`), receipt checker (`verdictlog verify-receipts`) and key pinning (`verdictlog pin-keys`).
- Standalone verify page (`verdictlog verify-page`): one HTML file that checks a ledger without running any of its code.
- Signed key changes: the old signing key signs the new one, and witnesses learn new keys only through that chain.
- Passkey (WebAuthn) reviewer sign-off, reviewer enrollment with state license checks, and separation of duties.
- Review time measured on the ledger's own clock, with a flag when a claimed review time is longer than observed.
- Server self-check alarm, append-only database guard, and signed receipts for every record.
- Prior-authorization compliance rules (`us.prior_auth.v1`, `v2`) and a compliance report.
- Python client, LangChain callback and MCP proxy integrations.
- Web console, Alembic migrations, SQLite and Postgres support, Docker image.
- Release pipeline: each version is published as a GitHub Release, a Docker image at `ghcr.io/patil1707/verdictlog` (with SBOM and build provenance) and a PyPI package with trusted-publishing attestations.
- Demo with 120 real California independent medical review cases (DMHC, CC BY) and synthetic reviews.

### Security

- Validation errors never echo the submitted request, so personal data sent by mistake isn't reflected back.
- Fields that look like personal data are refused.
