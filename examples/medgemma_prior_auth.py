"""A MedGemma 2 prior-authorization agent, on the record: a runnable example.

MedGemma 2 (Google, December 2026) is an open medical model with native tool
calling: it can query a patient's FHIR record, read a coverage policy and cite
what it used. This example lets it work three synthetic prior-authorization
requests for a lumbar spine MRI, and records everything in Verdictlog:

  - which model weights ran: the SHA-256 digest Ollama holds for the model,
  - every model call and every tool call (as keyed fingerprints, never the data),
  - the AI's recommendation, with the policy criteria it cites,
  - the clinician's signed review, the final decision and the member notice.

The three cases:

  A. conservative therapy documented; the AI recommends approve, Dr. Lee agrees and signs  -> clean
  B. no therapy documented; the AI recommends deny, Dr. Lee pends it for the therapy notes -> human override
  C. like B, but the workflow lets the AI's denial through with no clinician               -> flagged (high)

Case C is what Google's prohibited-use policy for MedGemma rules out: automated
decisions that affect people's rights or well-being in healthcare or insurance.
The AI only recommends; Verdictlog shows, case by case, whether a licensed
clinician decided.

Run it (start `verdictlog demo` in another terminal first; it prints an API key):

    set VL_API_KEY=vl_...                 (PowerShell: $env:VL_API_KEY="vl_...")
    python examples/medgemma_prior_auth.py --scripted      # no model needed: a scripted stand-in

    ollama pull medgemma2                 # about 7 GB (E4B); medgemma2:26b is about 19 GB
    pip install openai                    # Ollama serves an OpenAI-compatible API
    python examples/medgemma_prior_auth.py                 # the real model, via Ollama

Options: --model (default medgemma2), --ollama-url (default http://localhost:11434/v1),
--stream (default medgemma-pa). VL_BASE_URL defaults to http://localhost:8030.

Everything here is synthetic. MedGemma is a starting point for developers, not a
clinical product: it is used under Google's Health AI Developer Foundations
terms, and its output must be checked by a clinician.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import date, datetime, timedelta, timezone
from types import SimpleNamespace

from verdictlog import verifier as V
from verdictlog.client import Fingerprinter, Verdictlog, VerdictlogError
from verdictlog.integrations.openai import VerdictlogOpenAI
from verdictlog.reviewers import (
    ReviewerKey,
    credential_event,
    enrollment_event,
    evidence_viewed_event,
    license_check_event,
)
from verdictlog.weights import ollama_digest, weights_digest

POLICY = {
    "id": "MRI-LUMBAR",
    "version": "7",
    "title": "Lumbar spine MRI without contrast (CPT 72148)",
    "criteria": {
        "A": "Red-flag signs: progressive neurological deficit, suspected cauda equina syndrome, "
        "history of cancer, or suspected infection.",
        "B": "Low back pain or radiculopathy for at least 6 weeks despite at least 6 weeks of documented "
        "conservative therapy (physical therapy and/or NSAIDs).",
    },
    "rule": "Medically necessary when criterion A or criterion B is met.",
}

SYSTEM_PROMPT = (
    "You are a prior-authorization assistant for a health plan. You recommend; a licensed clinician decides. "
    "Use the tools to read the service request, the member's relevant FHIR records and the plan policy. "
    "Then call submit_recommendation exactly once: approve if the policy criteria are met, deny if they are "
    "clearly not met, pend if information needed to decide is missing. Name the policy criterion behind each "
    "reason. Never include names or other personal data."
)

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "get_request",
            "description": "The prior-authorization request: the service asked for and why.",
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_fhir",
            "description": "Search the member's FHIR R4 record. Returns a searchset Bundle.",
            "parameters": {
                "type": "object",
                "properties": {
                    "resource_type": {
                        "type": "string",
                        "enum": ["Condition", "Procedure", "MedicationStatement"],
                    }
                },
                "required": ["resource_type"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_policy",
            "description": "The plan's coverage policy for the requested service.",
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "submit_recommendation",
            "description": "Submit your recommendation for a clinician to review. Call exactly once.",
            "parameters": {
                "type": "object",
                "properties": {
                    "outcome": {"type": "string", "enum": ["approve", "deny", "pend"]},
                    "reasons": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Short reasons (under 80 characters each), each naming the policy "
                        "criterion it rests on.",
                    },
                    "confidence": {
                        "type": "string",
                        "description": 'A decimal between 0 and 1 as text, e.g. "0.82".',
                    },
                },
                "required": ["outcome", "reasons"],
            },
        },
    },
]


# --------------------------------------------------------------------------- synthetic FHIR records
def _day(days_ago: int) -> str:
    return (date.today() - timedelta(days=days_ago)).isoformat()


def _bundle(*resources: dict) -> dict:
    return {
        "resourceType": "Bundle",
        "type": "searchset",
        "total": len(resources),
        "entry": [{"resource": r} for r in resources],
    }


def _condition(patient: str, code: str, text: str, onset_days: int) -> dict:
    return {
        "resourceType": "Condition",
        "subject": {"reference": patient},
        "onsetDateTime": _day(onset_days),
        "clinicalStatus": {"coding": [{"code": "active"}]},
        "code": {"coding": [{"system": "http://hl7.org/fhir/sid/icd-10-cm", "code": code, "display": text}]},
    }


def synthetic_case(letter: str) -> dict:
    """Records for one synthetic member. A has 7 weeks of physical therapy and 8 of NSAIDs; B and C have none."""
    patient = f"Patient/synthetic-{letter.lower()}"
    request = {
        "resourceType": "ServiceRequest",
        "status": "active",
        "intent": "order",
        "subject": {"reference": patient},
        "code": {
            "coding": [
                {
                    "system": "http://www.ama-assn.org/go/cpt",
                    "code": "72148",
                    "display": "MRI lumbar spine without contrast",
                }
            ]
        },
        "authoredOn": _day(1),
        "reasonReference": [{"reference": "Condition/back"}],
    }
    if letter == "A":
        conditions = _bundle(_condition(patient, "M54.16", "Radiculopathy, lumbar region", 70))
        procedures = _bundle(
            {
                "resourceType": "Procedure",
                "status": "completed",
                "subject": {"reference": patient},
                "code": {
                    "coding": [
                        {
                            "system": "http://www.ama-assn.org/go/cpt",
                            "code": "97110",
                            "display": "Therapeutic exercises (physical therapy)",
                        }
                    ]
                },
                "performedPeriod": {"start": _day(56), "end": _day(7)},
            }
        )
        medications = _bundle(
            {
                "resourceType": "MedicationStatement",
                "status": "completed",
                "subject": {"reference": patient},
                "effectivePeriod": {"start": _day(63), "end": _day(7)},
                "medicationCodeableConcept": {
                    "coding": [
                        {
                            "system": "http://www.nlm.nih.gov/research/umls/rxnorm",
                            "code": "5640",
                            "display": "ibuprofen",
                        }
                    ]
                },
            }
        )
    else:
        conditions = _bundle(_condition(patient, "M54.50", "Low back pain, unspecified", 21))
        procedures, medications = _bundle(), _bundle()
    return {
        "request": request,
        "Condition": conditions,
        "Procedure": procedures,
        "MedicationStatement": medications,
    }


# --------------------------------------------------------------------------- a scripted stand-in model
def _call(n: int, name: str, args: dict) -> SimpleNamespace:
    return SimpleNamespace(
        id=f"call_{n}", type="function", function=SimpleNamespace(name=name, arguments=json.dumps(args))
    )


def _reply(content: str = "", calls: list | None = None) -> SimpleNamespace:
    msg = SimpleNamespace(role="assistant", content=content, tool_calls=calls or None)
    return SimpleNamespace(
        choices=[SimpleNamespace(message=msg, finish_reason="tool_calls" if calls else "stop")]
    )


class ScriptedMedGemma:
    """Answers like a tool-calling model would, from the tool results it is given. It lets the example
    (and its test) run without a GPU; pass --scripted. The decisions it makes are fixed rules, not AI."""

    def __init__(self):
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    def _create(self, *, messages, **_):
        tool_results = [m["content"] for m in messages if m.get("role") == "tool"]
        if not tool_results:
            return _reply(
                calls=[
                    _call(1, "get_request", {}),
                    _call(2, "get_policy", {}),
                    _call(3, "search_fhir", {"resource_type": "Condition"}),
                    _call(4, "search_fhir", {"resource_type": "Procedure"}),
                    _call(5, "search_fhir", {"resource_type": "MedicationStatement"}),
                ]
            )
        if not any('"recorded"' in r for r in tool_results):
            therapy = any('"97110"' in r for r in tool_results)
            if therapy:
                args = {
                    "outcome": "approve",
                    "confidence": "0.91",
                    "reasons": [
                        "Criterion B met: lumbar radiculopathy for 10 weeks",
                        "Criterion B met: 7 weeks of physical therapy and 8 weeks of NSAIDs",
                    ],
                }
            else:
                args = {
                    "outcome": "deny",
                    "confidence": "0.78",
                    "reasons": [
                        "Criterion B not met: low back pain for 3 weeks, not 6",
                        "Criterion B not met: no physical therapy or NSAIDs documented",
                        "Criterion A not met: no red-flag signs recorded",
                    ],
                }
            return _reply(calls=[_call(6, "submit_recommendation", args)])
        return _reply("Recommendation submitted for clinician review.")


# --------------------------------------------------------------------------- the demo
def _assistant_message(msg) -> dict:
    return {
        "role": "assistant",
        "content": msg.content or "",
        "tool_calls": [
            {
                "id": t.id,
                "type": "function",
                "function": {"name": t.function.name, "arguments": t.function.arguments},
            }
            for t in msg.tool_calls or []
        ],
    }


def _confidence(value) -> str | None:
    """The model's confidence as the ledger's decimal format ("0.82"), or None if it isn't one."""
    try:
        v = float(value)
    except (TypeError, ValueError):
        return None
    return f"{v:.2f}" if 0 <= v <= 1 else None


def _reason(text) -> str:
    """One reason, as the ledger takes it: a single line of at most 80 characters."""
    text = " ".join(str(text).split())
    return text if len(text) <= 80 else text[:77].rstrip() + "..."


def run_demo(
    vl: Verdictlog,
    llm,
    *,
    model: str,
    model_version: str,
    stream: str,
    fp: Fingerprinter,
    model_digest: str | None = None,
    out=print,
    max_turns: int = 6,
) -> dict:
    """Work cases A, B and C with `llm` (an OpenAI-style client), record everything in `stream`,
    and return {"cases": {letter: {...}}, "report": ..., "verified": bool}."""
    vl.create_stream(stream, profile="us.prior_auth.v2")
    agent = VerdictlogOpenAI(
        llm,
        vl,
        stream,
        agent_id="medgemma-pa-agent",
        fingerprinter=fp,
        fail_closed=True,
        model=model,
        model_version=model_version,
        model_digest=model_digest,
    )
    ai_actor = agent.recorder.ai_actor()  # model, version and, if known, the weights' digest
    if model_digest:
        out(f"Model weights: {model_digest}")

    # The reviewer, enrolled with her own signing key and checked (see examples/my_agent.py).
    dr_lee = ReviewerKey.generate()
    npi = "1234567893"  # a format-valid example NPI, not a real clinician
    now = datetime.now(timezone.utc)
    vl.log_batch(
        stream,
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
                    "taxonomies": [
                        {"code": "207R00000X", "primary": True, "state": "CA", "license": "A123456"}
                    ],
                },
                license_state="CA",
                source="example-registry",
            ),
        ],
    )
    dr = {"type": "human", "id": "dr-lee", "role": "physician"}
    run = time.strftime("%H%M%S")
    results = {}

    for letter in ("A", "B", "C"):
        case = f"pa-{run}-{letter.lower()}"
        data = synthetic_case(letter)
        proposal: dict = {}

        def submit_recommendation(outcome=None, reasons=None, confidence=None, **_):
            if outcome not in ("approve", "deny", "pend"):
                return {"recorded": False, "error": "outcome must be approve, deny or pend"}
            reasons = [_reason(r) for r in (reasons or []) if str(r).strip()][:10]
            event = {
                "type": "decision.proposed",
                "subject": case,  # noqa: B023 - used only within this case's pass of the loop
                "outcome": outcome,
                "actor": ai_actor,
                "reasons": reasons,
                "policy": {"id": POLICY["id"], "version": POLICY["version"]},
                "evidence": {
                    "clinical_inputs": fp.digest(json.dumps(data, sort_keys=True), purpose="clinical_inputs")  # noqa: B023 - used only within this case's pass of the loop
                },
                "attrs": {"jurisdiction": "CA"},
            }
            if (c := _confidence(confidence)) is not None:
                event["confidence"] = c
            r = vl.log(stream, event)
            proposal.update(outcome=outcome, reasons=reasons, confidence=event.get("confidence"))  # noqa: B023 - used only within this case's pass of the loop
            return {"recorded": True, "seq": (r or {}).get("entry", {}).get("seq")}

        # Tools see only this case's records: the model can't reach anyone else's.
        handlers = {
            "get_request": lambda **_: data["request"],  # noqa: B023 - used only within this case's pass of the loop
            "get_policy": lambda **_: POLICY,
            "search_fhir": lambda resource_type=None, **_: data.get(resource_type) or _bundle(),  # noqa: B023 - used only within this case's pass of the loop
            "submit_recommendation": submit_recommendation,
        }
        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": f"Prior-authorization request {case}: please review and recommend."},
        ]
        out(f"\nCase {letter} ({case})")
        for _ in range(max_turns):
            resp = agent.chat.completions.create(
                model=model, messages=messages, tools=TOOLS, temperature=0, subject=case
            )
            msg = resp.choices[0].message
            if not msg.tool_calls:
                break
            out(
                "  model called: "
                + ", ".join(
                    t.function.name
                    + (
                        f"({json.loads(t.function.arguments or '{}').get('resource_type')})"
                        if t.function.name == "search_fhir"
                        else ""
                    )
                    for t in msg.tool_calls
                )
            )
            messages.append(_assistant_message(msg))
            messages += agent.run_tools(resp, handlers, subject=case)
            if proposal:
                break

        if not proposal:
            out("  the model did not submit a recommendation; nothing to review")
            results[letter] = {"subject": case, "proposed": None, "final": None}
            continue
        out(f"  {model} recommends: {proposal['outcome']} (confidence {proposal.get('confidence') or 'n/a'})")
        for reason in proposal["reasons"]:
            out(f"    - {reason}")

        if letter == "C":
            final, actor = proposal["outcome"], {"type": "system", "id": "auto-adjudicator"}
            out(f"  workflow: finalized '{final}' automatically, no clinician")
        else:
            # Dr. Lee opens the evidence, then signs her own decision. She approves A as recommended; for B
            # she won't deny without the therapy notes, so she pends the request and asks for them.
            final = "approve" if letter == "A" else "pend"
            vl.log(
                stream,
                evidence_viewed_event(
                    case,
                    "dr-lee",
                    "physician",
                    {"clinical_notes": fp.digest(json.dumps(data, sort_keys=True), purpose="clinical_notes")},
                ),
            )
            review = {
                "type": "decision.reviewed",
                "subject": case,
                "outcome": final,
                "actor": dr,
                "reasons": ["criteria met as documented"]
                if final == "approve"
                else ["request physical therapy notes before deciding"],
                "occurred_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            }
            org = vl.prepare(stream, review)["org"]  # the signature binds the organization and stream
            vl.log(stream, dr_lee.sign(review, org, stream))  # only Dr. Lee's key can produce this
            actor = dr
            out(f"  Dr. Lee reviewed and signed: {final}")
        vl.log(
            stream,
            {
                "type": "decision.finalized",
                "subject": case,
                "outcome": final,
                "actor": actor,
                "attrs": {"jurisdiction": "CA"},
            },
        )
        vl.log(
            stream,
            {"type": "decision.notified", "subject": case, "actor": {"type": "system", "id": "letters"}},
        )
        results[letter] = {"subject": case, "proposed": proposal["outcome"], "final": final}

    vl.checkpoint(stream)
    report = vl.report(stream)
    report = report.get("body", report).get("report", report)
    records, keys = vl.records(stream), vl.public_keys()
    verified, checked, problem = V.check_records(records, keys)
    try:
        cp = vl._request("GET", f"/v1/streams/{stream}/checkpoints/latest")
        verified = verified and V.check_checkpoint(cp, keys) and V.check_checkpoint_matches(cp, records)
    except VerdictlogError:
        verified = False

    out("\nWhat Verdictlog found:")
    for letter, r in results.items():
        r["findings"] = [f["title"] for f in report["findings"] if r["subject"] in f["subjects"]]
        out(f"  Case {letter}: " + ("; ".join(r["findings"]) if r["findings"] else "no findings"))
    out(
        f"\n{checked} records, hash chain, signatures and checkpoint: "
        + ("verified" if verified else f"NOT verified ({problem})")
    )
    return {"cases": results, "report": report, "verified": verified}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--scripted", action="store_true", help="use a scripted stand-in instead of MedGemma 2")
    ap.add_argument("--model", default="medgemma2", help="Ollama model tag (default medgemma2, the E4B)")
    ap.add_argument("--ollama-url", default="http://localhost:11434/v1")
    ap.add_argument("--stream", default="medgemma-pa")
    args = ap.parse_args()

    api_key = os.environ.get("VL_API_KEY") or sys.exit(
        "Set VL_API_KEY to the API key `verdictlog demo` printed."
    )
    base_url = os.environ.get("VL_BASE_URL", "http://localhost:8030")
    vl = Verdictlog(api_key=api_key, base_url=base_url)
    # Fingerprints keep the records out of the ledger. In production, load a long random secret.
    fp = Fingerprinter(
        os.environ.get("VL_FINGERPRINT_SECRET") or "demo-only-fingerprint-secret-change-me-0123"
    )

    if args.scripted:
        llm, model, version = ScriptedMedGemma(), "medgemma2-scripted", "demo"
        digest = weights_digest(__file__)  # the stand-in's "weights" are this script
    else:
        try:
            from openai import OpenAI
        except ImportError:
            sys.exit(
                "The live mode talks to Ollama through the openai package: pip install openai "
                "(or run with --scripted)."
            )
        llm, model, version = OpenAI(base_url=args.ollama_url, api_key="ollama"), args.model, args.model
        try:
            digest = ollama_digest(args.model, args.ollama_url)  # which exact weights Ollama will run
        except Exception as e:  # noqa: BLE001
            sys.exit(
                f"Could not read {args.model} from Ollama ({e}). Is Ollama running, "
                f"and has `ollama pull {args.model}` finished?"
            )

    try:
        result = run_demo(
            vl, llm, model=model, model_version=version, stream=args.stream, fp=fp, model_digest=digest
        )
    except Exception as e:  # noqa: BLE001 - a missing model or a stopped server is the usual cause
        sys.exit(
            f"Demo stopped: {e}\nIs `verdictlog demo` running, and (without --scripted) "
            f"has `ollama pull {args.model}` finished?"
        )
    print(f"\nSee it in the console:  {base_url}/console/#/s/{args.stream}")
    print(
        f"Check it yourself:      verdictlog verify --base {base_url} --stream {args.stream} --api-key <your key>\n"
    )
    return 0 if result["verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
