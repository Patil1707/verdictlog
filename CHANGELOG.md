# Changelog

All notable changes to this project are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [semantic versioning](https://semver.org/).

## [Unreleased]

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
