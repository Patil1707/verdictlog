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
| `attestation` | `{alg: "ed25519", ...}` or `{alg: "webauthn", ...}` | no | A reviewer's own signature; only on `decision.reviewed` (see 1.1). |

Unknown fields are rejected. A `decision.reviewed` event MUST have a human actor.

### 1.1 Proof of clinical review

- **`reviewer.enrolled`**: `subject` is the reviewer's id; `attrs.role` is REQUIRED; `attrs.npi` is OPTIONAL. It carries either an Ed25519 key, `attrs.public_key` (64-hex), or a passkey: `attrs.webauthn_public_key` (base64url SPKI DER), `attrs.webauthn_alg` (`-7` ES256 or `-8` EdDSA), `attrs.credential_id_sha256` (64-hex SHA-256 of the credential id), `attrs.rp_id` and `attrs.origin` (`https://…`, or `http://localhost…` for development). It ties the key to the reviewer from that point in the log on. MUST NOT be recorded by an AI actor.
- **`credential.verified`**: `subject` is the reviewer's id. `outcome` is `verified` or `failed`; `attrs.source` is REQUIRED; `attrs.check` is `npi` (the default) or `state_license`. `expires_at` says until when the check counts as current. `reasons` lists why a check failed. MUST NOT be recorded by an AI actor.
  - `check: npi`: identity in the NPI registry. RECOMMENDED attrs: `npi`, `checked_at`, `npi_status`, `taxonomy`. `evidence.registry_response` SHOULD be the SHA-256 of the exact registry response. An NPI does not establish a licence.
  - `check: state_license`: a primary-source licence check. `attrs.license_state` (two letters) is REQUIRED; RECOMMENDED: `license_number`, `license_status`, `license_expires`, `checked_at`. `evidence.board_record` SHOULD be the SHA-256 of the board's record. `expires_at` SHOULD be no later than the day after the board's expiry date.
- **`review.evidence_viewed`**: a human actor and at least one `evidence` fingerprint (what was opened, never the content); `duration_ms` OPTIONAL.
- **Authority**: a server MUST require a separate permission (`reviewers:admin` in the reference server) to record `reviewer.enrolled` and `credential.verified`, so that the system writing decisions cannot vouch for its own reviewers.
- **Reviewer signature**: a `decision.reviewed` event MAY carry `attestation`. If present, `occurred_at` is REQUIRED. The signing input is

  `M = "verdictlog.review/v1\n" || canonical(event)`

  where `event` is the event exactly as stored (server defaults such as `spec`, `reasons`, `evidence` and `attrs` filled in) without the `attestation` field. The reference server's `POST /v1/streams/{name}/events/prepare` returns that event and its challenge without recording anything.
  - `alg: "ed25519"`: `{key: 64-hex, sig: 128-hex}`. `sig` MUST be a valid Ed25519 signature by `key` over `M`.
  - `alg: "webauthn"`: `{public_key, credential_id, authenticator_data, client_data_json, signature}`, all base64url, as returned by `navigator.credentials.get` (with `public_key` the enrolled SPKI). Following W3C WebAuthn Level 2 §7.2: `clientDataJSON.type` MUST be `webauthn.get`; `clientDataJSON.challenge` MUST equal base64url(SHA-256(`M`)); `crossOrigin` MUST NOT be true; the UP and UV flags MUST be set; `signature` MUST verify over `authenticator_data || SHA-256(client_data_json)` (ES256 DER-encoded ECDSA P-256, or EdDSA). Against the enrollment, SHA-256(`credential_id`) MUST equal `credential_id_sha256`, `authenticator_data[0:32]` MUST equal SHA-256(`rp_id`), and `clientDataJSON.origin` MUST equal `origin`. The signature counter is not checked (synced passkeys report 0).

  The server MUST reject an event whose signature does not verify. A verifier MUST also check that the key (and for passkeys the credential, RP ID and origin) was enrolled for `actor.id` by an earlier `reviewer.enrolled` entry.

## 2. Entries

The server wraps each event in an entry:

```json
{"v":1,"org":"acme","stream":"prior-auth","seq":42,"received_at":"2026-12-10T14:03:11.123456Z",
 "prev_hash":"<entry_hash of seq 41, or 64 zeros>","key_id":"<16 hex>","event":{...}}
```

- **Canonical bytes:** UTF-8 JSON, keys sorted, no insignificant whitespace, no floating-point numbers, no integers beyond ±(2^53−1). Event keys are ASCII tokens, so code-point and UTF-16 ordering agree, and the result is a strict subset of RFC 8785 (JCS).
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

Events MUST NOT contain personal data. Inputs are referenced by `HMAC-SHA256(key, value)`, computed by the client with a secret that never leaves the client. This lets the client later prove which inputs were used, while the ledger operator can't recover or guess them.

To keep fingerprints of different kinds of data unlinkable, clients SHOULD use a separate key per purpose: `key = HKDF-SHA256(secret, salt = none, info = "verdictlog/fingerprint/v1/" || purpose, length = 32)`, where `purpose` is 1-40 characters of `a-z 0-9 _ . -` (e.g. `member_id`, `clinical_notes`). The reference client's `Fingerprinter.digest(value, purpose)` does this; without a purpose it uses the secret directly, as in earlier versions.

Pseudonymous fingerprints, timestamps and reviewer ids can still be sensitive in combination. Access to records SHOULD be limited to those who need it; witnesses receive only signed checkpoints, never records.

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
  - **uncredentialed_reviewer**: no clinical reviewer's latest earlier `npi` check is `verified` and unexpired at review time
  - **unlicensed_reviewer**: no clinical reviewer's latest earlier `state_license` check is `verified` and unexpired at review time; when the case's final or proposed decision has `attrs.jurisdiction`, the check MUST be for that state
  - **no_evidence_viewed**: no clinical reviewer recorded `review.evidence_viewed` for the case before their review

Findings are signals to investigate, not legal conclusions. In particular, a short review is a reason to look closer, not proof that the review was inadequate.
