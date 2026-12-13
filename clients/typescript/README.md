# `@verdictlog/client`

TypeScript client for [Verdictlog](https://github.com/Patil1707/verdictlog): log AI decisions and fetch compliance reports from Node 18+.

Independent cryptographic verification still uses the Python CLI (`verdictlog verify`) or the standalone verify page.

## Install

```bash
# from the repo (until published to npm)
cd clients/typescript && npm install && npm run build
```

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

## Status

Early 0.1 mirror of the Python client (`log`, `records`, `checkpoint`, `report`, `Fingerprinter`). PRs welcome for receipts files and case export.
