# Verify Verdictlog stream (GitHub Action)

Composite action that installs Verdictlog and runs `verdictlog verify` against a hosted stream.

```yaml
- uses: Patil1707/verdictlog/action@main
  with:
    base-url: https://ledger.example.com
    stream: prior-auth
    api-key: ${{ secrets.VL_API_KEY }}
    org: acme
    witness-url: https://witness.example.com
    min-cosignatures: "1"
    state-file: verify-state.json
```

Upload `verify-state.json` as an artifact between runs so truncation of the log is detected.
