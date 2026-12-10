"""Compliance report built only from the signed records.

The checks mirror what state prior-auth AI laws and plan auditors ask:
was every denial decided by a human clinician, did that review look real,
which model version was involved, and was the member notified.
"""
from __future__ import annotations

import json
from collections import Counter, OrderedDict
from statistics import median

from app.crypto import Signer, canonical_json, iso_utc, record_hash, verify_chain
from app.util import utcnow

from .models import Record

RUBBER_STAMP_SECONDS = 60
CLINICAL_ROLES = {"physician", "nurse", "pharmacist"}

FLAG_TEXT = {
    "denied_without_human": "Denied with no human review",
    "non_clinical_denial": "Denial reviewed by a non-clinician",
    "rubber_stamp": f"Possible rubber stamp (agreed with AI denial in under {RUBBER_STAMP_SECONDS}s)",
    "no_member_notice": "Decision recorded but member not notified",
}
SEVERITY = {"denied_without_human": "bad", "non_clinical_denial": "bad",
            "rubber_stamp": "warn", "no_member_notice": "warn"}


def build_cases(records: list[Record]) -> "OrderedDict[str, dict]":
    cases: OrderedDict[str, dict] = OrderedDict()
    for r in records:
        rec = json.loads(r.record_json)
        ev = rec["event"]
        c = cases.setdefault(ev["case"], {"ref": ev["case"], "events": [], "ai": None, "reviews": [],
                                          "determination": None, "notice": None, "flags": []})
        item = {"seq": rec["seq"], "at": rec["received_at"], "event": ev, "hash": r.record_hash}
        c["events"].append(item)
        t = ev["type"]
        if t == "ai_recommendation":
            c["ai"] = ev
        elif t == "human_review":
            c["reviews"].append(ev)
        elif t == "determination":
            c["determination"] = ev
        elif t == "member_notice":
            c["notice"] = ev
    for c in cases.values():
        c["flags"] = case_flags(c)
    return cases


def case_flags(c: dict) -> list[str]:
    flags = []
    det, ai = c["determination"], c["ai"]
    if det and det["decision"] == "deny":
        if det["decided_by"] == "auto" or not c["reviews"]:
            flags.append("denied_without_human")
        if any(rv["reviewer_role"] not in CLINICAL_ROLES for rv in c["reviews"]):
            flags.append("non_clinical_denial")
        if ai and ai["recommendation"] == "deny" and any(
            rv["decision"] == "deny" and rv["seconds_spent"] < RUBBER_STAMP_SECONDS for rv in c["reviews"]
        ):
            flags.append("rubber_stamp")
    if det and not c["notice"]:
        flags.append("no_member_notice")
    return flags


def compliance_report(records: list[Record], public_key_hex: str, stream: str) -> dict:
    exported = [{"record": json.loads(r.record_json), "hash": r.record_hash, "signature": r.signature}
                for r in records]
    ok, n_ok, err = verify_chain(exported, public_key_hex)
    cases = build_cases(records)
    decided = [c for c in cases.values() if c["determination"]]
    denials = [c for c in decided if c["determination"]["decision"] == "deny"]
    ai_denials = [c for c in denials if c["ai"]]
    clinician_reviewed = [c for c in denials if c["reviews"] and c["determination"]["decided_by"] == "human"
                          and all(rv["reviewer_role"] in CLINICAL_ROLES for rv in c["reviews"])]
    review_secs = [rv["seconds_spent"] for c in cases.values() for rv in c["reviews"]]
    overrides = [c for c in cases.values() if c["ai"] and c["reviews"]
                 and c["reviews"][-1]["decision"] != c["ai"]["recommendation"]]
    flag_counts = Counter(f for c in cases.values() for f in c["flags"])
    versions = Counter(f'{c["ai"]["model"]} {c["ai"]["model_version"]}' for c in cases.values() if c["ai"])
    pct = lambda a, b: round(100 * a / b, 1) if b else 0.0  # noqa: E731
    return {
        "stream": stream,
        "chain_ok": ok, "records_verified": n_ok, "records_total": len(records), "chain_error": err,
        "chain_head": records[-1].record_hash if records else None,
        "cases": len(cases), "decided": len(decided),
        "approved": sum(1 for c in decided if c["determination"]["decision"] == "approve"),
        "auto_approved": sum(1 for c in decided if c["determination"]["decision"] == "approve"
                             and c["determination"]["decided_by"] == "auto"),
        "denials": len(denials), "ai_assisted_denials": len(ai_denials),
        "ai_assisted_denial_pct": pct(len(ai_denials), len(denials)),
        "clinician_decided_denial_pct": pct(len(clinician_reviewed), len(denials)),
        "median_review_seconds": int(median(review_secs)) if review_secs else 0,
        "human_overrides": len(overrides),
        "flag_counts": {k: flag_counts.get(k, 0) for k in FLAG_TEXT},
        "flagged_cases": [c["ref"] for c in cases.values() if any(SEVERITY[f] == "bad" for f in c["flags"])],
        "model_versions": dict(versions),
        "period_start": records[0].received_at.date().isoformat() if records else None,
        "period_end": records[-1].received_at.date().isoformat() if records else None,
    }


def sign_report(report: dict, signer: Signer) -> dict:
    """Wrap a report in a signed envelope anyone can check with the public key."""
    body = {"v": 1, "kind": "report", "generated_at": iso_utc(utcnow()), "report": report}
    h = record_hash(body)
    return {"body": body, "canonical": canonical_json(body), "hash": h, "signature": signer.sign(h),
            "public_key": signer.public_key_hex}
