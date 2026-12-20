# What to open-source vs keep commercial

Verdictlog’s value splits into two layers. Open-sourcing the wrong layer makes
you a feature inside someone else’s product; closing the wrong layer kills
adoption.

## Open (this repository)

Ship these under Apache-2.0 so builders and auditors can trust the math:

| Keep open | Why |
|---|---|
| Hash chain, Merkle proofs, verifier, witness protocol | Trust requires inspectable cryptography |
| Event schema + profiles plugin API | Integrations and rule packs need a stable core |
| Python / TS clients, LangChain, MCP, OpenAI, CrewAI adapters | Distribution — meet agents where they already run |
| Case evidence export, FHIR bridge, CI verify action | Make auditors successful without a sales call |
| Helm chart / Docker | Self-hosters and security reviewers |
| Community rule packs (examples) | Let domains contribute without forking the ledger |

**Rule of thumb:** if an auditor must re-implement it to believe you, open it.

## Keep commercial (do not dump into this repo)

| Keep closed / paid | Why |
|---|---|
| Multi-tenant hosted cloud + SSO / SCIM / RBAC | Ops + enterprise procurement, not crypto |
| Managed outside-witness network with SLA | Your trust network is the moat |
| Vertical compliance console (prior-auth ops, auditor seats, BAA) | Workflow product, not a library |
| SOC 2 / HIPAA / support / on-call | Buyers pay for assurance |
| Customer-specific rule packs with legal review | Services + liability |
| Per-case billing, usage metering, admin APIs | Priced per completed case, not per seat |

**Rule of thumb:** if the buyer is compliance/legal and the deliverable is a
workflow or a guarantee, charge for it.

## One product, open where it must be

Verdictlog is planned as one product (the commercial part is in development, not for sale yet):
prior-authorization cases prepared by AI, decided by a licensed
clinician and proven in the ledger. It has three layers:

1. **The proof** (this repo, open) → the ledger, verifiers and witness, so buyers, auditors and
   courts can check the records offline without trusting us.
2. **The rules** (commercial) → state and federal rule packs kept current, plugged in as packages.
3. **The work** (commercial) → the review desk and hosted ledger with managed witnesses, on top of
   the same API.

Do **not** open-source the hosted control plane “for growth.” Competitors will
rehost it; you will still own support burden. Do open-source verifiers and
adapters so customers are not locked into hoping your UI is honest.

## License note

Apache-2.0 is intentional: enterprises can ship it. If you later need a
fair-code / open-core clause for the cloud UI, keep that UI in a separate
repo with a different license — do not relicense the verifier.
