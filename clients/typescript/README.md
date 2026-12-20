# `@verdictlog/client`

TypeScript client for [Verdictlog](https://github.com/Patil1707/verdictlog): log AI decisions and fetch compliance reports from Node 18+.

Independent cryptographic verification still uses the Python CLI (`verdictlog verify`) or the standalone verify page.

## Install

```bash
npm install @verdictlog/client
```

Or from the repo: `cd clients/typescript && npm ci && npm test`.

## Usage

```ts
import { Verdictlog, Fingerprinter } from "@verdictlog/client";

const fp = new Fingerprinter(process.env.VL_FINGERPRINT_SECRET!);
const vl = new Verdictlog({
  apiKey: process.env.VL_API_KEY!,
  baseUrl: process.env.VL_BASE_URL || "http://127.0.0.1:8030",
});

await vl.log("prior-auth", {
  type: "decision.proposed",
  subject: "case-8812",
  actor: { type: "ai", id: "pa-agent", model: "pa-model", model_version: "2.4" },
  outcome: "deny",
  policy: { id: "LS-MRI", version: "3" },
  confidence: "0.88",
  evidence: { clinical_inputs: fp.digest(chartText, "clinical_inputs") },
});

const report = await vl.report("prior-auth");
```

Fingerprints match the Python client's byte for byte (tested against vectors it produced), so
records written from Node and from Python can be matched. Fingerprint whole numbers, strings,
lists and objects; fractions are refused by neither client but print differently in each language.

## Status

Early mirror of the Python client (`log`, `records`, `checkpoint`, `report`, `publicKeys`,
`Fingerprinter`). Client errors (4xx) fail at once; 409, 429, 5xx and network errors are retried
with backoff. PRs welcome for receipts files and case export.
