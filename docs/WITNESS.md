# Running a public witness

A witness is what makes a Verdictlog log trustworthy to people who don't trust its operator. It keeps its
own copy of the latest checkpoint of every log it watches, cosigns a new checkpoint only with a proof
that the log grew without changing anything, and keeps signed evidence if a log ever shows two different
histories. The model is the one Certificate Transparency monitors and the
[C2SP tlog-witness](https://github.com/C2SP/C2SP/blob/main/tlog-witness.md) design use.

A witness proves nothing if the log's operator runs it. Run it at a different organisation: a customer,
an auditor, an insurer, a partner, a university, or a non-profit. Two witnesses from unrelated
organisations are better than one.

## What it needs

- A small Linux server (1 vCPU, 512 MB RAM, 10 GB disk is plenty) at a provider the log operator doesn't
  control, with ports 80 and 443 open.
- A DNS name for it, e.g. `witness.example.org`.
- Docker with the Compose plugin.
- The public key of each log it should watch, given to you by the log's operator out of band
  (`verdictlog pin-keys --base <ledger> --out keys.json`, a contract annex, a signed email). Never take
  a log's key only from the log itself.

## Deploy

```bash
git clone https://github.com/Patil1707/verdictlog && cd verdictlog/deploy/witness
cp witness.env.example witness.env       # set WITNESS_DOMAIN
$EDITOR trusted-logs.txt                 # one log public key (hex) per line
WITNESS_DOMAIN=witness.example.org docker compose up -d
curl https://witness.example.org/v1/keys # the witness's own public key, and the log keys it trusts
```

The stack is the published `ghcr.io/patil1707/verdictlog` image running `verdictlog witness` (as a
non-root user, read-only filesystem, no Linux capabilities) behind [Caddy](https://caddyserver.com),
which gets and renews the TLS certificate and exposes only `/v1/*`. Pin an image version in production:
`VERDICTLOG_VERSION=0.2.2 docker compose up -d`.

## Connect a log to it

Publish the witness's public key (from `/v1/keys`) somewhere the log's users can find it independently
of the log: your website, the contract, a signed announcement. Then the log's operator sets

```bash
VL_WITNESS_URLS=https://witness.example.org
VL_WITNESS_KEYS=<the witness public key, hex>
VL_LOG_ORIGIN=<the ledger's public name, e.g. ledger.acme-health.com>
```

and every checkpoint is sent to the witness for a cosignature. Verifiers check it with

```bash
verdictlog verify --base https://ledger.acme-health.com --stream prior-auth --api-key vl_... \
  --keys ledger-keys.json --witness https://witness.example.org --witness-keys witness-keys.json \
  --min-cosignatures 1
```

which fails if the log dropped or changed anything the witness cosigned.

## Look after it

- **The database is the witness's memory.** If it is lost, the witness can no longer tell that a log
  rolled back. Back up `/data/witness.db` daily to storage the log operator can't reach
  (`sqlite3 /data/witness.db ".backup /backup/witness-$(date +%F).db"`, or continuous replication with
  [Litestream](https://litestream.io)). For many logs, use Postgres:
  `--database-url postgresql+psycopg://...`.
- **The signing key is the witness's identity.** It is in `/data/keys` (owner-only). Back it up offline,
  or keep it in AWS KMS so it can't be copied: set `VLW_SIGNING_KEYS=awskms:///alias/<name>` in
  `witness.env` with an `ECC_NIST_EDWARDS25519` key; the witness needs only `kms:GetPublicKey` and
  `kms:Sign`. Rotations are signed by the old key and the new one, so verifiers that pinned the old key
  follow them.
- **Watch for evidence.** `GET /v1/evidence` lists any proof the witness collected that a log signed two
  histories (a fork, or a rollback). It should always be empty; alert if it isn't, and tell the log's
  users. Point uptime monitoring at `GET /v1/keys`.
- **Update** with `docker compose pull && docker compose up -d`; schema migrations run on start.
- **Add a log** by adding its key to `trusted-logs.txt` and `docker compose restart witness`. Later
  keys of a log you trust are accepted through its signed key changes.

## What a witness does and doesn't promise

It promises that every checkpoint it cosigned extends the previous one it cosigned for that log, and
that it will refuse, and keep evidence of, anything else. It doesn't see the records themselves (only
tree heads and proofs), so running one exposes no customer data. It can't tell whether a log recorded
every case or whether the records are true; see [HARDENING.md](HARDENING.md#7-what-no-log-can-prove).
