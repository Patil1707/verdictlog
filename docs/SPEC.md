# Verdictlog specification, v1

Status: draft 2 (0.2.0). The key words MUST, SHOULD and MAY are used as in RFC 2119.

## 1. Events: `verdictlog.event/v1`

An event describes one step of an AI-assisted decision.

| Field | Type | Required | Notes |
|---|---|---|---|
| `spec` | `"verdictlog.event/v1"` | added by the server | |
| `type` | `decision.proposed` / `decision.reviewed` / `decision.finalized` / `decision.notified` / `action.requested` / `action.executed` / `review.evidence_viewed` / `reviewer.enrolled` / `credential.verified` | yes | `action.requested` is logged before a tool runs, `action.executed` after. The last three are described in 1.1 |
| `subject` | string, `[A-Za-z0-9._:/@-]{1,128}` | yes | Pseudonymous case reference. MUST NOT contain personal data. |
| `actor` | `{type: ai\|human\|system, id, role?, model?, model_version?, model_digest?}` | yes | `ai` actors MUST include `model` and `model_version`. `model_digest` is OPTIONAL and only allowed on `ai` actors: `sha256:` and 64 lowercase hex digits naming the exact weights (see 1.2). |
| `outcome` | token | for proposed, reviewed and finalized | The profile restricts the allowed values. |
| `policy` | `{id, version}` | no | The rule or policy that was applied. |
| `confidence` | decimal string 0–1 | no | Strings, not floats. |
| `reasons` | list of strings (max 20) | no | |
| `evidence` | map token → 64-hex | no | Fingerprints of inputs (see 6). |
| `duration_ms` | integer | no | For reviews: time spent. |
| `occurred_at` | RFC 3339 string | no | Client clock. MUST be a real date and time; a server SHOULD refuse one more than 10 minutes ahead of its clock. Only `received_at` (section 2) is vouched for by the ledger. |
| `attrs` | map token → string (max 30) | no | Extension point. |
| `attestation` | `{alg: "ed25519", ...}` or `{alg: "webauthn", ...}` | no | A reviewer's own signature; only on `decision.reviewed` (see 1.1). |

Unknown fields are rejected. A `decision.reviewed` event MUST have a human actor. Text MUST be valid Unicode (no lone surrogates).

### 1.2 Model digests

`model` and `model_version` are labels; `actor.model_digest` names the bytes. Clients SHOULD compute it as:

- a single model file (for example `.gguf`): `sha256:` + the SHA-256 of the file;
- a model folder (for example a Hugging Face snapshot): every regular file under it, following links and skipping files and folders whose names start with `.`; for each, the line `<lowercase hex SHA-256 of the file>  <path relative to the folder, with "/">` and a newline (`\n`); the lines sorted by path (as Unicode code points) and concatenated as UTF-8; `sha256:` + the SHA-256 of that text. The folder's tokenizer, chat template and configuration count, since they change behaviour too;
- a runtime's own content address when the runtime pins the model by one, for example the digest Ollama reports for a model in `/api/tags` (the SHA-256 of its manifest, which names every layer by SHA-256).

A report SHOULD point out AI recommendations made under the same `model` and `model_version` with different digests.

### 1.1 Proof of clinical review

- **`reviewer.enrolled`**: `subject` is the reviewer's id; `attrs.role` is REQUIRED; `attrs.npi` is OPTIONAL. It carries either an Ed25519 key, `attrs.public_key` (64-hex), or a passkey: `attrs.webauthn_public_key` (base64url SPKI DER), `attrs.webauthn_alg` (`-7` ES256 or `-8` EdDSA), `attrs.credential_id_sha256` (64-hex SHA-256 of the credential id), `attrs.rp_id` and `attrs.origin` (`https://…`, or `http://localhost…` for development). It ties the key to the reviewer from that point in the log on. MUST NOT be recorded by an AI actor.
- **`credential.verified`**: `subject` is the reviewer's id. `outcome` is `verified` or `failed`; `attrs.source` is REQUIRED; `attrs.check` is `npi` (the default) or `state_license`. `expires_at` says until when the check counts as current. `reasons` lists why a check failed. MUST NOT be recorded by an AI actor.
  - `check: npi`: identity in the NPI registry. RECOMMENDED attrs: `npi`, `checked_at`, `npi_status`, `taxonomy`. `evidence.registry_response` SHOULD be the SHA-256 of the exact registry response. An NPI does not establish a licence.
  - `check: state_license`: a primary-source licence check. `attrs.license_state` (two letters) is REQUIRED; RECOMMENDED: `license_number`, `license_status`, `license_expires`, `checked_at`. `evidence.board_record` SHOULD be the SHA-256 of the board's record. `expires_at` SHOULD be no later than the day after the board's expiry date.
- **`review.evidence_viewed`**: a human actor and at least one `evidence` fingerprint (what was opened, never the content); `duration_ms` OPTIONAL.
- **Authority**: a server MUST require a separate permission (`reviewers:admin` in the reference server) to record `reviewer.enrolled` and `credential.verified`, so that the system writing decisions cannot vouch for its own reviewers.
- **Reviewer signature**: a `decision.reviewed` event MAY carry `attestation`. If present, `occurred_at` is REQUIRED. The signing input is

  `M = "verdictlog.review/v2\n" || org || "/" || stream || "\n" || canonical(event)`

  where `org` and `stream` name the log the review is recorded in (the entry's `org` and `stream`), and `event` is the event exactly as stored (server defaults such as `spec`, `reasons`, `evidence` and `attrs` filled in) without the `attestation` field. Naming the log stops a signed review from being replayed into another organisation's or stream's record. The reference server's `POST /v1/streams/{name}/events/prepare` returns that event, the `org` and `stream`, and the challenge, without recording anything.
  - `alg: "ed25519"`: `{key: 64-hex, sig: 128-hex}`. `sig` MUST be a valid Ed25519 signature by `key` over `M`.
  - `alg: "webauthn"`: `{public_key, credential_id, authenticator_data, client_data_json, signature}`, all base64url, as returned by `navigator.credentials.get` (with `public_key` the enrolled SPKI). Following W3C WebAuthn Level 2 §7.2: `clientDataJSON.type` MUST be `webauthn.get`; `clientDataJSON.challenge` MUST equal base64url(SHA-256(`M`)); `crossOrigin` MUST NOT be true; the UP and UV flags MUST be set; `signature` MUST verify over `authenticator_data || SHA-256(client_data_json)` (ES256 DER-encoded ECDSA P-256, or EdDSA). Against the enrollment, SHA-256(`credential_id`) MUST equal `credential_id_sha256`, `authenticator_data[0:32]` MUST equal SHA-256(`rp_id`), and `clientDataJSON.origin` MUST equal `origin`. The signature counter is not checked (synced passkeys report 0).

  The server MUST reject an event whose signature does not verify, and one whose key (and for passkeys the credential, RP ID and origin) was not enrolled for `actor.id` by an earlier `reviewer.enrolled` entry in the same stream (or earlier in the same batch). Otherwise anyone able to write events could add a signature every verifier must reject, and the append-only log would fail verification for good. It MUST refuse the same signed review twice (409). A verifier MUST also check the enrollment itself.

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

### 2.1 Receipts

The response to every accepted write is the record as stored: `{"entry", "entry_hash", "leaf_hash",
"key_id", "signature"}`. It is the ledger's signed statement that this exact entry holds position `seq` in
that log, so the writer SHOULD keep it (the reference client writes one JSON object per line:
`{"v":1,"kind":"receipt","base_url":...,"record":{...}}`). A receipt is valid if its `entry_hash` and
`leaf_hash` match its canonical entry and its `signature` verifies under a trusted ledger key. If the log
later serves a different entry at that position, or fewer records, the log was changed after the fact;
the receipt is evidence of it, signed by the ledger itself.

## 3. Checkpoints (signed tree heads)

```json
{"v":1,"kind":"checkpoint","log_origin":"ledger.example.com","org":"acme","stream":"prior-auth",
 "tree_size":42,"root_hash":"<hex>","chain_head":"<entry_hash of seq tree_size>",
 "issued_at":"...","key_id":"<16 hex>"}
```

- `root_hash` is the RFC 6962 Merkle Tree Hash over the leaf hashes of entries 1..tree_size.
- The signature is Ed25519 over SHA-256(canonical bytes of the body).
- The log origin is `log_origin/org/stream`.

### 3.1 Key changes

`GET /v1/keys` returns the log's public keys and `rotations`, one statement per key change, oldest first:

```json
{"body": {"v":1,"kind":"key_rotation","algorithm":"Ed25519","previous_key_id":"<16 hex>",
          "key_id":"<16 hex>","public_key":"<64 hex>","issued_at":"..."},
 "signature":"<previous key, Ed25519 over SHA-256(canonical body)>",
 "new_key_signature":"<new key, over the same digest>"}
```

`key_id` MUST be the first 16 hex characters of SHA-256 over the raw public key. A party that trusts some keys (pinned, or configured at a witness) accepts a new key only through a chain of statements from a trusted key, each verifying under both the previous and the new key. If one key signed statements for two different successors, it MUST be treated as compromised and neither successor accepted. A served key whose ID matches a pinned key but whose public key differs MUST be treated as a swapped key: a failure.

Where a key is held (a file, a KMS, an HSM) doesn't change anything here: signatures are plain Ed25519 (RFC 8032) either way.

### 3.2 Per-customer keys

An org MAY have its own signing keys. They sign that org's entries (§2); checkpoints are always signed by a log key. Called with an API key, `GET /v1/keys` adds the caller's org keys to `keys`, each with `"org": "<slug>"`, and the org's key changes as `org_rotations` (same format as §3.1, a chain of its own). Without an API key it lists only log keys. A verifier given an org's pinned keys MUST accept org keys only through `org_rotations` from those pins, MUST NOT accept a checkpoint signed by an org key, and from the first entry an org key signed, MUST fail any later entry of that org signed by another key. An entry signed by one org's key MUST NOT verify as another org's.

### 3.3 Timestamps

A checkpoint MAY carry RFC 3161 time-stamp tokens from timestamp authorities (TSAs), served with it as

```json
"timestamps": [{"tsa_url": "https://tsa.example/tsr", "gen_time": "2026-12-19T10:00:00Z",
                "token": "<base64 of the DER TimeStampResp, exactly as the TSA sent it>"}]
```

The token's message imprint MUST be SHA-256 over the canonical checkpoint body (the digest the log signs), its status `granted`. The log SHOULD send a nonce and request the TSA's certificate, check the reply's imprint and nonce, and keep only tokens that pass. A verifier counts a token only if its signature and certificate chain verify to a TSA root it trusts and the imprint matches; `gen_time` is then independent evidence that the checkpoint, and every entry it covers, existed by that time. Some TSAs encode the token's certificate set out of DER order; it is not covered by the TSA's signature, so verifiers MAY sort it before parsing, and MUST NOT change the stored token.

## 4. Proofs

- **Inclusion:** an RFC 6962 audit path for leaf `seq-1` in a tree of size `tree_size`, verified as in RFC 9162 §2.1.3.2.
- **Consistency:** an RFC 6962 consistency proof between two checkpoint sizes, verified as in RFC 9162 §2.1.4.2.

## 5. Witness protocol

`POST /v1/add-checkpoint` with:

```json
{"checkpoint": {"body": {...}, "key_id": "...", "signature": "..."}, "old_size": N, "consistency_proof": ["<hex>", ...],
 "key_rotations": [ ... the log's key-change statements (§3.1) ... ]}
```

The witness:

1. MUST reject checkpoints not signed by a log key it trusts (403). It MAY learn a new log key only through the submitted key-change statements (§3.1), from a key it already trusts, and SHOULD remember it. Its `GET /v1/keys` SHOULD list the log keys it trusts (`trusted_log_public_keys`), so verifiers can confirm a log's keys with a second party.
2. MUST answer 409 `{"witness_size": M}` when `old_size` differs from the size it last cosigned for that origin. The log retries with a proof from M.
3. MUST refuse a smaller size, the same size with a different root, and a consistency proof that does not verify. Anyone can submit checkpoints, so it MUST keep evidence only of what the log's own signatures prove: a **fork** (two checkpoints it signed with the same size and different roots) or a **rollback** (a checkpoint it signed with a smaller size and a later `issued_at` than one already witnessed). A replay of an older checkpoint ("stale") or a failing proof is refused without evidence.
4. Otherwise it returns a cosignature:

```json
{"body":{"v":1,"kind":"cosignature","origin":"...","tree_size":42,"root_hash":"...",
         "checkpoint_hash":"<SHA-256 of canonical checkpoint body>","witnessed_at":"...","witness_key_id":"..."},
 "key_id":"...","signature":"<Ed25519 over SHA-256(canonical body)>"}
```

A log SHOULD check each cosignature (pinned witness key, `checkpoint_hash`, size, root, origin) before storing it. Verifiers SHOULD pin witness public keys and require a minimum number of distinct valid cosignatures.

### 5.1 What a verifier checks

A verifier MUST check that every record and checkpoint names the org and stream it was asked to verify: one ledger key signs every log of a deployment, so another log's records verify on their own. It MUST treat an unknown key or a malformed signature as a failure, never as "could not check", and MUST check a checkpoint's `kind` is `checkpoint`. A shorter log is still internally valid, so to detect dropped records a verifier SHOULD remember the size and root it last verified (later runs must extend it), or compare against what an outside witness cosigned. The reference CLI does this with `--state` and `--witness`, and fails on an empty stream unless `--allow-empty` is given.

Keys a verifier fetches from the log only show the log is consistent with itself. A verifier SHOULD use keys pinned earlier (following key changes per §3.1) or keys an outside witness says it trusts, and SHOULD check that every key used is one each witness trusts. A verifier that runs code served by the log (such as the log's own web console) is a convenience, not an independent check: a compromised log could serve code that skips the checks.

## 6. Privacy

Events MUST NOT contain personal data. A server SHOULD refuse obvious mistakes; the reference server refuses `attrs` named like personal fields (for example `patient_name`, `dob`, `address`, `phone`, `email`, `mrn`) and email addresses, US social security numbers and phone numbers anywhere in `subject`, `actor.id`, `reasons` or `attrs`. That guard cannot recognise every name, so the obligation stays with the integration. Inputs are referenced by `HMAC-SHA256(key, value)`, computed by the client with a secret that never leaves the client. This lets the client later prove which inputs were used, while the ledger operator can't recover or guess them.

To keep fingerprints of different kinds of data unlinkable, clients SHOULD use a separate key per purpose: `key = HKDF-SHA256(secret, salt = none, info = "verdictlog/fingerprint/v1/" || purpose, length = 32)`, where `purpose` is 1-40 characters of `a-z 0-9 _ . -` (e.g. `member_id`, `clinical_notes`). The reference client's `Fingerprinter.digest(value, purpose)` does this; without a purpose it uses the secret directly, as in earlier versions.

Pseudonymous fingerprints, timestamps and reviewer ids can still be sensitive in combination. Access to records SHOULD be limited to those who need it; witnesses receive only signed checkpoints, never records.

## 7. Profiles

A profile restricts allowed values and defines compliance rules evaluated over verified entries. Each profile has a name, a version and a tier; each rule has a key, a title, a severity and optionally a `reference` to the law or policy it maps to. Reports include the profile version and each finding's reference.

Built-in profiles: `generic.v1` (no rules), `us.prior_auth.v1` and `us.prior_auth.v2`. Every report's summary also counts outside reviews: an `action.executed` event whose `outcome` is `overturned` or `upheld` records an appeal or independent review of the case's decision (`external_reviews`, `external_overturned`; the latest such event per case counts), and reviews the ledger timed itself (`reviews_timed_by_ledger`, `median_ledger_review_ms`, see 7.1). Profile outcome lists apply to `decision.*` events only. Further profiles ("rule packs") are separate packages loaded at start-up; see [RULE_PACKS.md](RULE_PACKS.md).

`us.prior_auth.v1` is the **community baseline**: four starter checks for testing, demos and self-hosting. It is not mapped to a specific state law and is not legal advice. Production rule packs that track individual state and federal requirements as they change are maintained separately.
- **Outcomes:** approve, deny, partial, pend.
- **Human roles:** physician, nurse, pharmacist, psychologist, dentist, non_clinical.
- **Rules:**
  - denial not decided by a licensed clinician
  - denial reviewed by a non-clinician
  - clinician agreed with an AI denial in under 60 seconds
  - decision finalized but member not notified

`us.prior_auth.v2` keeps the v1 outcomes and roles. A clinical review only supports a denial if its outcome is the final decision's outcome (a signed "approve" never covers a "deny"); "agreeing review" below means that. For each denial:
  - **adverse_without_clinician**: the final decision is not by a person, or no clinical review agrees with it
  - **non_clinical_reviewer**: a non-clinician reviewed it
  - **final_contradicts_clinician**: the latest clinical review's outcome differs from the final decision
  - **rubber_stamp**: an agreeing clinical review of an AI denial took under 60 seconds, by the shorter of its claimed `duration_ms` and the ledger-timed review (7.1)
  - **review_time_unsupported**: a clinical review of a denial claims a `duration_ms` more than 60 000 ms longer than the ledger-timed review (7.1)
  - **review_time_missing**: an AI denial was finalized but no agreeing clinical review recorded `duration_ms` and the ledger couldn't time any of them, so the short-review check can't run
  - **not_notified**: finalized but the member was not notified
  - **unsigned_review**: no agreeing review is signed by a key enrolled for that reviewer before the review
  - **uncredentialed_reviewer**: no agreeing reviewer's latest earlier `npi` check is `verified` and unexpired at review time
  - **unlicensed_reviewer**: no agreeing reviewer's latest earlier `state_license` check is `verified` and unexpired at review time (an expiry that can't be read counts as not current); when the case's final or proposed decision has `attrs.jurisdiction`, the check MUST be for that state
  - **no_evidence_viewed**: no agreeing reviewer recorded `review.evidence_viewed` for the case before their review
  - **late_record**: an event of the case was received more than 48 hours after its own `occurred_at` (a late batch, or backdating)

Findings are signals to investigate, not legal conclusions. In particular, a short review is a reason to look closer, not proof that the review was inadequate.

### 7.1 Review time on the ledger's clock

An event is **sent live** if it has no `occurred_at`, or if the entry's `received_at` is within 2 minutes
of its `occurred_at`. For a `decision.reviewed` entry R by actor A on subject S, take the first earlier
`review.evidence_viewed` entry V by A on S. If both R and V were sent live, the **ledger-timed review** is
`R.received_at − V.received_at`. `received_at` is set and signed by the ledger, so the writer can't
choose it; otherwise no ledger-timed review exists for R.
