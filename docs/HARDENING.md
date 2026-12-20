# Hardening a Verdictlog deployment

The hash chain, signatures and Merkle checkpoints make any change to history *detectable*. This guide
covers the deployment choices that decide **who** can still change history, and how fast you find out.
The aim: no single party (an engineer, a database administrator, the ledger operator, a witness) can
rewrite or hide a record without leaving evidence someone else holds.

## 1. Run the outside witness at a different organisation

The witness is what catches an insider who has both the database and the ledger's signing key: it keeps
its own copy of every checkpoint it cosigned, and refuses a log that doesn't extend it. Run on the same
servers by the same people, it proves nothing.

- Have a customer, auditor, partner or a managed witness service run `verdictlog witness` on their own
  infrastructure. Two witnesses from different organisations are better than one.
- Pin each witness's public key on the ledger (`VL_WITNESS_KEYS`) and in every verifier (`--witness-keys`).
- Verify with `--witness <url> --min-cosignatures <n>`: a log that dropped or changed anything a witness
  cosigned fails.
- Set `VL_LOG_ORIGIN` to this deployment's public name, so its checkpoints can't be confused with another
  deployment's at a shared witness.
- [WITNESS.md](WITNESS.md) is a guide for whoever runs the witness: HTTPS, backups, key custody, alerts.

## 2. Run the server as a database role that can only insert

Migration 0002 adds triggers that refuse UPDATE, DELETE and TRUNCATE of records, cosignatures and a
checkpoint's signed columns (0003 and 0004 add them to stored Merkle nodes and timestamps). Only the owner of the tables can drop triggers, so the server must not
connect as the owner:

```bash
# as the owner (who runs migrations, after a backup):
verdictlog db upgrade --database-url postgresql+psycopg://owner:...@db/verdictlog
verdictlog db current --database-url postgresql+psycopg://owner:...@db/verdictlog   # shows the guard
verdictlog db app-grants --role verdictlog_app > grants.sql
psql -U owner -d verdictlog -c "CREATE ROLE verdictlog_app LOGIN PASSWORD '...'; GRANT CONNECT ON DATABASE verdictlog TO verdictlog_app;"
psql -U owner -d verdictlog -f grants.sql

# the server:
VL_DATABASE_URL=postgresql+psycopg://verdictlog_app:...@db/verdictlog VL_AUTO_MIGRATE=false verdictlog serve
```

The app role gets SELECT and INSERT on records, stored Merkle nodes, checkpoints, cosignatures and timestamps, UPDATE of
`checkpoints.witness_status` only, and what it needs on orgs, API keys, streams and rate counters. As that
role, UPDATE/DELETE/TRUNCATE of records, dropping or disabling the triggers are all refused by Postgres.
Keep the owner's credentials out of the application's environment, and log their use.

## 3. Alert on the self-check

The server re-verifies every stream every `VL_SELF_CHECK_INTERVAL_SECONDS` (default 300): hashes, chain,
leaf hashes, signatures, the latest checkpoint, that each stream's head matches its records, and that the
log still extends what it saw at its previous check (a log rewritten and re-signed since then fails).

- `GET /healthz` includes `"integrity": "ok" | "failed" | "unchecked"`; point your monitoring at it.
- `VL_ALERT_WEBHOOK_URL` receives `{"event": "integrity.failed" | "integrity.restored", "org", "stream",
  "error", "detected_at", "log_origin", "text"}`; with `VL_ALERT_WEBHOOK_SECRET` set, verify
  `X-Verdictlog-Signature: sha256=<hex HMAC-SHA256 of the raw body>` before trusting it.
- The memory of what it saw is lost on restart. Treat unexpected restarts of the ledger as worth a look,
  and rely on the witness for the long term.

## 4. Keep receipts where records are created

Every write returns the record signed by the ledger. The system that sent it should keep it
(`Verdictlog(..., receipts="receipts.jsonl")`, or store the response yourself), on storage the ledger's
operators can't change. `verdictlog verify-receipts` then proves the log still holds every record the
ledger signed, unchanged. Receipts also cover records written since the last checkpoint.

## 5. Send events as they happen

The ledger's `received_at` is the only clock nobody else controls. When an integration sends the
reviewer's `review.evidence_viewed` the moment the chart opens and `decision.reviewed` the moment they
decide (within two minutes of the times the events give), the ledger times the review itself and flags a
claimed `duration_ms` more than a minute longer (`review_time_unsupported`). Events uploaded hours later
can't be timed this way; the report shows how many reviews the ledger timed (`reviews_timed_by_ledger`).

Have the reviewer sign each decision with their own passkey, so a false statement is theirs and nobody
else can re-create it after an edit.

## 6. Protect the signing key

- Keep `VL_KEYS_DIR` on encrypted storage readable only by the server's user; back it up offline.
- Rotate with `verdictlog rotate-signing-key`; old public keys stay published so old records still verify. Each change is published as a statement signed by the old key and the new one, which witnesses, verifiers and `verdictlog pin-keys` follow; restart the server to start signing with the new key.
- Rotate on a schedule and after any suspected exposure. A stolen old key could sign a key change of its own; if that ever happens, the old key will have signed two successors and every verifier refuses both, which is your alarm.
- Give auditors your keys through a second channel (the contract, a published page, or `verdictlog pin-keys --witness`), not only from the ledger itself.
- Better: keep the key in AWS KMS, where it is generated and used inside FIPS 140-3 validated HSMs and
  can't be exported. Create an asymmetric `ECC_NIST_EDWARDS25519` key with usage `SIGN_VERIFY`, give the
  server's role only `kms:GetPublicKey` and `kms:Sign` on it, and set
  `VL_SIGNING_KEYS=awskms:///alias/verdictlog` (`pip install "verdictlog[aws]"`). Existing file keys keep
  verifying, and the move to KMS is published as a signed key change. To rotate, create a new KMS key and
  add it to the end of the list. `verdictlog signing-keys` shows where each key is held. Other key stores
  plug in through `verdictlog.kms.register_scheme`.
- With KMS the key can't be stolen, but whoever can call `kms:Sign` can still sign. Restrict that role,
  log its use with CloudTrail, and keep the witness at another organisation: it catches a rewrite even
  if it was signed with your real key.

## 6b. Give each customer their own key

`verdictlog create-org-key acme` gives an org its own file key; `VL_ORG_SIGNING_KEYS` points at a key in
the customer's own KMS account instead (they grant your server's role `kms:Sign` on it, and can revoke
it). That key signs the org's records; checkpoints stay signed by the log. The customer pins their key
and verifies with `verdictlog verify --org-keys acme-keys.json`: from the first record their key signed,
a record signed with any other key fails, so the operator can't add to or rewrite that customer's history
with the log's own key. The server's self-check enforces the same rule, and refuses a record signed with
another org's key.

## 6c. Timestamp checkpoints

A checkpoint's `issued_at` is the log's own claim. Set `VL_TIMESTAMP_URLS` to one or more RFC 3161
timestamp authorities (a commercial one such as DigiCert or Sectigo, a free one such as FreeTSA, or your
own) and `VL_TIMESTAMP_ROOTS` to their root certificates: each checkpoint's hash is then signed by the
authority's clock, tokens are checked before they are stored, and `verdictlog verify --tsa-roots
roots.pem --min-timestamps 1` checks them independently. Records in a timestamped checkpoint can't be
backdated past that time. An authority that is down doesn't stop checkpoints; it is asked again later.

## 6a. Give auditors a verifier that doesn't come from you

The console's Verify tab runs code your server sends, so it can't prove anything to someone who doesn't trust your server. Auditors should use the command-line verifier (installed from PyPI or GitHub) or the standalone page from `verdictlog verify-page`, opened from their own computer, with pinned keys and the witness. To let that page read the ledger, set `VL_CORS_ORIGINS` to the origin it is served from, or `*` if it is opened as a file (reads only, with an API key; no cookies).

## 7. What no log can prove

A record shows what a system said, signed and in order. It can't show that the system reported every
case, or that what it reported was true. Reconcile counts against independent sources (claims systems,
denial letters sent, the prior-authorization metrics payers publish under CMS-0057-F, appeal outcomes),
and audit a random sample of cases against the original charts.
