# Privacy

Verdictlog is software you run yourself. The project and its maintainers do not operate a hosted service for this code, and receive no data from your deployment: there is no telemetry, analytics, crash reporting or update check.

This page describes what the software does with data when you run it.

## What is recorded

Verdictlog records decision events: what was decided, by which agent or reviewer, under which policy, and when. Events must not contain personal data ([spec, section 6](docs/SPEC.md#6-privacy)):

- Use a case reference as the subject, never a name or other identifier of a person.
- Inputs are referenced by HMAC-SHA256 fingerprints computed on the client with a secret that never leaves the client (`VL_FINGERPRINT_SECRET`). The ledger stores the fingerprint, not the input, and cannot recover it.
- The reference server refuses fields named like personal data (for example `patient_name`, `dob`, `email`) and email addresses, US social security numbers and phone numbers in free-text fields. This check cannot catch every case, so keeping personal data out remains the responsibility of the integration.

## Where data goes

| Component | Sends | To |
|---|---|---|
| Python client, MCP server and proxy, framework integrations | Decision events and fingerprints | Only the Verdictlog server you configure (`VL_BASE_URL`, default `http://127.0.0.1:8030`) |
| Ledger server | Signed checkpoints (a Merkle root, tree size and signature, no records) | Only the witnesses you configure |
| Reviewer credential check (`lookup_npi`), used only when you call it | The NPI number being checked | The public US NPI registry, `npiregistry.cms.hhs.gov` |
| Web console and verification page | Nothing to third parties; all scripts and styles are served by your own server | — |

The MCP and framework integrations record calls your application already makes. They do not contact AI providers themselves. Your use of those providers is covered by the providers' own terms.

## Storage, retention and deletion

Records are stored in the database you configure (SQLite or PostgreSQL), on infrastructure you control. You decide who can access it and how long it is kept.

The ledger is append-only by design: an individual record cannot be changed or removed without breaking verification. This is why personal data must stay out of events. To end retention, remove an entire stream or database under your own data-retention policy.

## Fingerprints and metadata

Fingerprints, timestamps and reviewer ids are pseudonymous but may still be sensitive in combination. Limit access to records to the people who need it.

## Questions

Open an issue on [GitHub](https://github.com/Patil1707/verdictlog/issues). Report security problems privately as described in [SECURITY.md](SECURITY.md).
