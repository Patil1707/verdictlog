# Verdictlog specification, v1

Status: draft 1 (0.1.0). The key words MUST, SHOULD and MAY are used as in RFC 2119.

## 1. Events: `verdictlog.event/v1`

An event describes one step of an AI-assisted decision.

| Field | Type | Required | Notes |
|---|---|---|---|
| `spec` | `"verdictlog.event/v1"` | added by the server | |
| `type` | `decision.proposed` / `decision.reviewed` / `decision.finalized` / `decision.notified` / `action.requested` / `action.executed` / `review.evidence_viewed` / `reviewer.enrolled` / `credential.verified` | yes | `action.requested` is logged before a tool runs, `action.executed` after. The last three are described in 1.1 |
| `subject` | string, `[A-Za-z0-9._:/@-]{1,128}` | yes | Pseudonymous case reference. MUST NOT contain personal data. |
| `actor` | `{type: ai\|human\|system, id, role?, model?, model_version?}` | yes | `ai` actors MUST include `model` and `model_version`. |
| `outcome` | token | for proposed, reviewed and finalized | The profile restricts the allowed values. |
| `policy` | `{id, version}` | no | The rule or policy that was applied. |
| `confidence` | decimal string 0–1 | no | Strings, not floats. |
| `reasons` | list of strings (max 20) | no | |
| `evidence` | map token → 64-hex | no | Fingerprints of inputs (see 6). |
| `duration_ms` | integer | no | For reviews: time spent. |
| `occurred_at` | RFC 3339 string | no | Client clock, for information only. |
| `attrs` | map token → string (max 30) | no | Extension point. |
| `attestation` | `{alg: "ed25519", key: 64-hex, sig: 128-hex}` | no | A reviewer's own signature; only on `decision.reviewed` (see 1.1). |

Unknown fields are rejected. A `decision.reviewed` event MUST have a human actor.

### 1.1 Proof of clinical review

- **`reviewer.enrolled`**: `subject` is the reviewer's id. `attrs.public_key` (64-hex Ed25519) and `attrs.role` are REQUIRED; `attrs.npi` is OPTIONAL. Ties a signing key to a reviewer from that point in the log on. MUST NOT be recorded by an AI actor.
- **`credential.verified`**: `subject` is the reviewer's id. `outcome` is `verified` or `failed`; `attrs.source` is REQUIRED (e.g. `nppes`). RECOMMENDED attrs: `npi`, `checked_at`, `expires_at`, `npi_status`, `taxonomy`, `license_state`. `evidence.registry_response` SHOULD be the SHA-256 of the exact registry response. `reasons` lists why a check failed.
- **`review.evidence_viewed`**: a human actor and at least one `evidence` fingerprint (what was opened, never the content); `duration_ms` OPTIONAL.
- **Reviewer signature**: a `decision.reviewed` event MAY carry `attestation`. If present, `occurred_at` is REQUIRED, and `sig` MUST be a valid Ed25519 signature by `key` over

  `"verdictlog.review/v1\n" || canonical(event)`

  where `event` is the event exactly as stored (server defaults such as `spec`, `reasons`, `evidence` and `attrs` filled in) without the `attestation` field. The server MUST reject an event whose signature does not verify. A verifier SHOULD also check that `key` was enrolled for `actor.id` by an earlier `reviewer.enrolled` entry.

## 2. Entries

The server wraps each event in an entry:

```json
{"v":1,"org":"acme","stream":"prior-auth","seq":42,"received_at":"2026-12-10T14:03:11.123456Z",
 "prev_hash":"<entry_hash of seq 41, or 64 zeros>","key_id":"<16 hex>","event":{...}}
```

- **Canonical bytes:** UTF-8 JSON, keys sorted by code point, no insignificant whitespace, no floating-point numbers. Without floats this is a strict subset of RFC 8785.
- `entry_hash = SHA-256(canonical bytes)`
- `leaf_hash = SHA-256(0x00 || canonical bytes)`, as in RFC 6962
- `signature = Ed25519(private key, entry_hash as 32 bytes)`
- `key_id` = the first 16 hex characters of SHA-256(raw 32-byte public key)

`seq` starts at 1 and has no gaps. `prev_hash` links the entries into a hash chain.

## 3. Checkpoints (signed tree heads)

```json
{"v":1,"kind":"checkpoint","log_origin":"ledger.example.com","org":"acme","stream":"prior-auth",
 "tree_size":42,"root_hash":"<hex>","chain_head":"<entry_hash of seq tree_size>",
 "issued_at":"...","key_id":"<16 hex>"}
```

- `root_hash` is the RFC 6962 Merkle Tree Hash over the leaf hashes of entries 1..tree_size.
- The signature is Ed25519 over SHA-256(canonical bytes of the body).
- The log origin is `log_origin/org/stream`.

## 4. Proofs

- **Inclusion:** an RFC 6962 audit path for leaf `seq-1` in a tree of size `tree_size`, verified as in RFC 9162 §2.1.3.2.
- **Consistency:** an RFC 6962 consistency proof between two checkpoint sizes, verified as in RFC 9162 §2.1.4.2.

## 5. Witness protocol

`POST /v1/add-checkpoint` with:

```json
{"checkpoint": {"body": {...}, "key_id": "...", "signature": "..."}, "old_size": N, "consistency_proof": ["<hex>", ...]}
```

The witness:

1. MUST reject checkpoints not signed by a log key it trusts (403).
2. MUST answer 409 `{"witness_size": M}` when `old_size` differs from the size it last cosigned for that origin. The log retries with a proof from M.
3. MUST refuse a smaller size (a rollback), or the same size with a different root or a failing consistency proof (a fork), and SHOULD keep the conflicting checkpoint as evidence.
4. Otherwise it returns a cosignature:

```json
{"body":{"v":1,"kind":"cosignature","origin":"...","tree_size":42,"root_hash":"...",
         "checkpoint_hash":"<SHA-256 of canonical checkpoint body>","witnessed_at":"...","witness_key_id":"..."},
 "key_id":"...","signature":"<Ed25519 over SHA-256(canonical body)>"}
```

Verifiers SHOULD pin witness public keys and require a minimum number of distinct valid cosignatures.

## 6. Privacy

Events MUST NOT contain personal data. Inputs are referenced by `HMAC-SHA256(secret, value)`, computed by the client with a secret that never leaves the client. This lets the client later prove which inputs were used, while the ledger operator can't recover or guess them.

## 7. Profiles

A profile restricts allowed values and defines compliance rules evaluated over verified entries. Each profile has a name, a version and a tier; each rule has a key, a title, a severity and optionally a `reference` to the law or policy it maps to. Reports include the profile version and each finding's reference.

Built-in profiles: `generic.v1` (no rules), `us.prior_auth.v1` and `us.prior_auth.v2`. Profile outcome lists apply to `decision.*` events only. Further profiles ("rule packs") are separate packages loaded at start-up; see [RULE_PACKS.md](RULE_PACKS.md).

`us.prior_auth.v1` is the **community baseline**: four starter checks for testing, demos and self-hosting. It is not mapped to a specific state law and is not legal advice. Production rule packs that track individual state and federal requirements as they change are maintained separately.
- **Outcomes:** approve, deny, partial, pend.
- **Human roles:** physician, nurse, pharmacist, psychologist, dentist, non_clinical.
- **Rules:**
  - denial not decided by a licensed clinician
  - denial reviewed by a non-clinician
  - clinician agreed with an AI denial in under 60 seconds
  - decision finalized but member not notified

`us.prior_auth.v2` keeps the v1 outcomes, roles and checks (its short-review check counts clinical reviewers only) and adds, for each denial with a clinical review:
  - **unsigned_review**: no clinical review is signed by a key enrolled for that reviewer before the review
  - **uncredentialed_reviewer**: no clinical reviewer's latest earlier credential check is `verified` and unexpired at review time
  - **no_evidence_viewed**: no clinical reviewer recorded `review.evidence_viewed` for the case before their review

Findings are signals to investigate, not legal conclusions.
