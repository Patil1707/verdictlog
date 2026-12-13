# Verdictlog Helm chart

Deploys the ledger, an outside witness, and (optionally) Postgres.

```bash
helm upgrade --install verdictlog ./deploy/helm/verdictlog \
  --set ledger.logOrigin=ledger.example.com \
  --set postgresql.auth.password='set-a-real-password'
```

Then create an org/key:

```bash
kubectl exec -it deploy/verdictlog-verdictlog-ledger -- \
  verdictlog create-org acme "Acme Health"
kubectl exec -it deploy/verdictlog-verdictlog-ledger -- \
  verdictlog create-key acme --scopes events:write records:read checkpoints:write streams:admin
```

For production, set `witness.trustKeys` to the ledger's public key(s) instead of `--trust-url`, and point `databaseUrl` at a managed Postgres.
