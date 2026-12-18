"""Connect your own prior-authorization agent to Verdictlog: a runnable example.

Start the demo first (`verdictlog demo`), then in a second terminal:

    set VL_API_KEY=vl_...              (PowerShell: $env:VL_API_KEY="vl_...")
    set VL_BASE_URL=http://localhost:8030
    python my_agent.py

It creates a stream called "my-agent", enrols one clinician with her own signing key,
and records five cases the way a real integration would:

  1. the AI suggests a denial; Dr. Lee reads the chart, agrees and signs   -> clean
  2. the AI suggests a denial; the system denies with no clinician         -> flagged (high)
  3. the AI suggests a denial; Dr. Lee agrees after 20 seconds             -> flagged (rubber stamp)
  4. the AI suggests a denial; Dr. Lee disagrees and approves              -> a human override
  5. sent live: Dr. Lee opens the chart, decides 3 seconds later, but the
     review claims 8 minutes                                              -> flagged (ledger timed it)

Cases 1-4 are sent the way a nightly or hourly upload would be: an hour after they happened,
so the ledger can't time them itself and goes by the times they claim. Case 5 is sent as it
happens, so the ledger times the review on its own clock, which the integration can't set.

Every record the ledger accepts comes back signed. The script keeps those receipts in
my-agent-receipts.jsonl; `verdictlog verify-receipts` later proves the log still holds them.

Then it prints what Verdictlog found. Run it again and it adds five new cases.
Everything here is synthetic: never send real patient data to a demo.
"""

import os
import sys
import time
from datetime import datetime, timedelta, timezone

from verdictlog.client import Fingerprinter, Verdictlog
from verdictlog.reviewers import (
    ReviewerKey,
    credential_event,
    enrollment_event,
    evidence_viewed_event,
    license_check_event,
)

API_KEY = os.environ.get("VL_API_KEY") or sys.exit("Set VL_API_KEY to the API key `verdictlog demo` printed.")
BASE_URL = os.environ.get("VL_BASE_URL", "http://localhost:8030")
STREAM = "my-agent"

RECEIPTS = "my-agent-receipts.jsonl"

vl = Verdictlog(api_key=API_KEY, base_url=BASE_URL, receipts=RECEIPTS)  # keeps every signed receipt
vl.create_stream(STREAM, profile="us.prior_auth.v2")

# Patient details never leave your side: Verdictlog stores keyed fingerprints of them.
# In production, load a long random secret from your own secret store.
fp = Fingerprinter(secret="replace-me-with-your-own-32-byte-secret")  # noqa: S106 - placeholder for the demo

# Enrol the reviewer. In production her key lives on her device (or is a passkey), and your
# credentialing team checks her NPI (verdictlog.reviewers.lookup_npi) and her state licence.
dr_lee = ReviewerKey.generate()
npi = "1234567893"  # a format-valid example NPI, not a real clinician
now = datetime.now(timezone.utc)
vl.log_batch(
    STREAM,
    [
        enrollment_event("dr-lee", dr_lee.public_hex, "physician", npi=npi),
        license_check_event(
            "dr-lee",
            "CA",
            "A123456",
            "active",
            source="example-state-board",
            license_expires=(now + timedelta(days=400)).date().isoformat(),
            evidence_sha256=fp.digest("board record for dr-lee"),
        ),
        credential_event(
            "dr-lee",
            npi,
            {
                "found": True,
                "enumeration_type": "NPI-1",
                "status": "A",
                "taxonomies": [{"code": "207R00000X", "primary": True, "state": "CA", "license": "A123456"}],
            },
            license_state="CA",
            source="example-registry",
        ),
    ],
)

run = time.strftime("%H%M%S")
moment = iter(range(10_000))
an_hour_ago = now - timedelta(hours=1)


def at() -> str:
    """Times a few seconds apart, an hour ago: these cases are uploaded after the fact."""
    return (an_hour_ago + timedelta(seconds=next(moment))).strftime("%Y-%m-%dT%H:%M:%SZ")


def live() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def ai_proposes(case: str, when=at) -> None:
    vl.log(
        STREAM,
        {
            "type": "decision.proposed",
            "subject": case,
            "outcome": "deny",
            "occurred_at": when(),
            "actor": {"type": "ai", "id": "my-pa-agent", "model": "my-model", "model_version": "1.0"},
            "policy": {"id": "MRI-LUMBAR", "version": "7"},
            "confidence": "0.86",
            "reasons": ["conservative therapy not documented"],
            "evidence": {"clinical_inputs": fp.digest(f"chart text for {case}")},
            "attrs": {"jurisdiction": "CA"},
        },
    )


def clinician_decides(case: str, outcome: str, seconds: int, when=at, really_took: float = 0) -> None:
    vl.log(
        STREAM,
        evidence_viewed_event(
            case,
            "dr-lee",
            "physician",
            {"clinical_notes": fp.digest(f"notes for {case}")},
            duration_ms=seconds * 1000 // 2,
            occurred_at=when(),
        ),
    )
    time.sleep(really_took)
    review = {
        "type": "decision.reviewed",
        "subject": case,
        "outcome": outcome,
        "occurred_at": when(),
        "duration_ms": seconds * 1000,
        "actor": {"type": "human", "id": "dr-lee", "role": "physician"},
    }
    org = vl.prepare(STREAM, review)["org"]  # the signature binds the organization and stream
    vl.log(STREAM, dr_lee.sign(review, org, STREAM))  # only Dr. Lee's key can produce this
    finish(case, outcome, {"type": "human", "id": "dr-lee", "role": "physician"}, when)


def finish(case: str, outcome: str, actor: dict, when=at) -> None:
    vl.log(
        STREAM,
        {
            "type": "decision.finalized",
            "subject": case,
            "outcome": outcome,
            "occurred_at": when(),
            "actor": actor,
        },
    )
    vl.log(
        STREAM,
        {
            "type": "decision.notified",
            "subject": case,
            "occurred_at": when(),
            "actor": {"type": "system", "id": "letters"},
        },
    )


cases = {
    f"case-{run}-{n}": label
    for n, label in enumerate(
        ["clean", "no clinician", "rubber stamp", "human override", "claims 8 min, took 3 s"], start=1
    )
}
c1, c2, c3, c4, c5 = cases
for case in (c1, c2, c3, c4):
    ai_proposes(case)
clinician_decides(c1, "deny", seconds=6 * 60)
finish(c2, "deny", {"type": "system", "id": "rules-engine"})
clinician_decides(c3, "deny", seconds=20)
clinician_decides(c4, "approve", seconds=9 * 60)
print("Case 5 is sent live: the doctor 'reviews' for 3 seconds...")
ai_proposes(c5, when=live)
clinician_decides(c5, "deny", seconds=8 * 60, when=live, really_took=3)

vl.checkpoint(STREAM)  # seal the log now (the server also does this on its own every minute or so)
report = vl.report(STREAM)
report = report.get("body", report).get("report", report)
print(f"\nRecorded {len(cases)} cases in '{STREAM}'. What Verdictlog found for them:\n")
for case, label in cases.items():
    hits = [f["title"] for f in report["findings"] if case in f["subjects"]]
    print(f"  {case}  ({label}): " + ("; ".join(hits) if hits else "no findings"))
print(
    f"\nWhole stream: {report['subjects']} cases, {report['human_overrides_of_ai']} human override(s) of the AI, "
    f"{report['signed_reviews']}/{report['reviews']} reviews signed."
)
print(f"\nSee it in the console:  {BASE_URL}/console/#/s/{STREAM}")
print(f"Check it yourself:      verdictlog verify --base {BASE_URL} --stream {STREAM} --api-key <your key>")
print(
    f"\nKept the ledger's signed receipt for every record in {RECEIPTS}. Prove the log still holds them all:"
)
print(f"  verdictlog verify-receipts --base {BASE_URL} --api-key <your key> --receipts {RECEIPTS}\n")
