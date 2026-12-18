"""Export a Verdictlog case as FHIR R4 AuditEvent + Provenance (JSON Bundle).

This is a bridge for healthcare systems that already store audit data as FHIR.
It does **not** replace cryptographic verification — keep the case evidence pack
(and `verdictlog verify`) as the source of truth. The Bundle references entry
hashes and the Merkle checkpoint so a receiver can still check the ledger.

    from verdictlog.export import fetch_case_pack
    from verdictlog.fhir import case_to_fhir_bundle

    pack = fetch_case_pack(client, "prior-auth", "case-8812")
    bundle = case_to_fhir_bundle(pack)
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

FHIR_JSON = "application/fhir+json"
# Namespace for Verdictlog's own code systems and extensions. FHIR only needs it to be
# unique and controlled by the project; it does not have to resolve.
NS = "https://github.com/Patil1707/verdictlog/fhir"
SYSTEM_EVENT = f"{NS}/event-type"
SYSTEM_OUTCOME = f"{NS}/outcome"
SYSTEM_ACTOR = f"{NS}/actor-type"


def _id(prefix: str, value: str) -> str:
    digest = hashlib.sha256(f"{prefix}:{value}".encode()).hexdigest()[:16]
    return f"{prefix}-{digest}"


def _coding(system: str, code: str, display: str | None = None) -> dict:
    out = {"system": system, "code": code}
    if display:
        out["display"] = display
    return out


def _agent_for(actor: dict | None) -> dict:
    actor = actor or {}
    atype = actor.get("type") or "unknown"
    return {
        "type": {"coding": [_coding(SYSTEM_ACTOR, atype, atype)], "text": atype},
        "who": {"display": actor.get("id") or atype},
        "requestor": atype in ("human", "ai"),
        "network": {"type": "5"},  # URI
    }


def _audit_event(step: dict, *, stream: str, subject: str, pack: dict) -> dict:
    ev_type = step.get("type") or "unknown"
    outcome = step.get("outcome")
    recorded = step.get("received_at") or pack.get("generated_at")
    entity = [
        {
            "what": {"display": subject},
            "type": {
                "coding": [
                    {
                        "system": "http://terminology.hl7.org/CodeSystem/audit-entity-type",
                        "code": "2",
                        "display": "System Object",
                    }
                ]
            },
            "name": subject,
            "detail": [
                {"type": "entry_hash", "valueString": step.get("entry_hash") or ""},
                {"type": "leaf_hash", "valueString": step.get("leaf_hash") or ""},
                {"type": "seq", "valueString": str(step.get("seq") or "")},
                {"type": "stream", "valueString": stream},
            ],
        }
    ]
    return {
        "resourceType": "AuditEvent",
        "id": _id("ae", f"{stream}:{step.get('seq')}"),
        "type": _coding(SYSTEM_EVENT, ev_type, ev_type),
        "subtype": [{"coding": [_coding(SYSTEM_EVENT, ev_type)]}],
        "action": "E",
        "recorded": recorded,
        "outcome": "0"
        if (outcome not in ("error", "deny") or step.get("type") == "decision.finalized")
        else "4",
        "outcomeDesc": outcome,
        "agent": [_agent_for(step.get("actor"))],
        "source": {
            "site": pack.get("base_url") or "verdictlog",
            "observer": {"display": "Verdictlog"},
            "type": [
                {
                    "coding": [
                        {
                            "system": "http://terminology.hl7.org/CodeSystem/security-source-type",
                            "code": "4",
                            "display": "Application Server",
                        }
                    ]
                }
            ],
        },
        "entity": entity,
        "extension": [
            {"url": f"{NS}/StructureDefinition/signature", "valueString": step.get("signature") or ""},
            {"url": f"{NS}/StructureDefinition/key-id", "valueString": step.get("key_id") or ""},
        ],
    }


def _provenance(pack: dict) -> dict:
    subject = pack["subject"]
    stream = pack["stream"]
    targets = []
    for s in pack.get("timeline") or []:
        if s.get("type") == "reviewer.enrolled":
            continue
        seq = s.get("seq")
        targets.append({"reference": f"AuditEvent/{_id('ae', f'{stream}:{seq}')}"})
    cp = pack.get("checkpoint") or {}
    body = cp.get("body") or {}
    agents = []
    if pack.get("proposed"):
        agents.append(
            {
                "type": {
                    "coding": [
                        _coding(
                            "http://terminology.hl7.org/CodeSystem/provenance-participant-type",
                            "composer",
                            "Composer",
                        )
                    ]
                },
                "who": {"display": (pack["proposed"].get("actor") or {}).get("id") or "ai"},
            }
        )
    for rev in pack.get("reviews") or []:
        agents.append(
            {
                "type": {
                    "coding": [
                        _coding(
                            "http://terminology.hl7.org/CodeSystem/provenance-participant-type",
                            "verifier",
                            "Verifier",
                        )
                    ]
                },
                "who": {"display": (rev.get("actor") or {}).get("id") or "reviewer"},
            }
        )
    return {
        "resourceType": "Provenance",
        "id": _id("prov", f"{stream}:{subject}"),
        "target": targets or [{"display": subject}],
        "recorded": pack.get("generated_at"),
        "activity": {"coding": [_coding(SYSTEM_EVENT, "case_evidence", "Verdictlog case evidence")]},
        "agent": agents or [{"who": {"display": "verdictlog"}}],
        "entity": [
            {
                "role": "source",
                "what": {"display": f"verdictlog:{stream}/{subject}"},
                "extension": [
                    {
                        "url": f"{NS}/StructureDefinition/merkle-root",
                        "valueString": body.get("root_hash") or "",
                    },
                    {
                        "url": f"{NS}/StructureDefinition/tree-size",
                        "valueString": str(body.get("tree_size") or ""),
                    },
                    {
                        "url": f"{NS}/StructureDefinition/checkpoint-signature",
                        "valueString": cp.get("signature") or "",
                    },
                ],
            }
        ],
    }


def case_to_fhir_bundle(pack: dict, *, bundle_type: str = "collection") -> dict[str, Any]:
    """Build a FHIR R4 Bundle (AuditEvent per timeline step + one Provenance)."""
    if pack.get("kind") != "case_evidence":
        raise ValueError("expected a Verdictlog case_evidence pack")
    stream, subject = pack["stream"], pack["subject"]
    entries = []
    for step in pack.get("timeline") or []:
        if step.get("type") in ("reviewer.enrolled", "credential.verified"):
            continue
        ae = _audit_event(step, stream=stream, subject=subject, pack=pack)
        entries.append({"fullUrl": f"urn:uuid:{ae['id']}", "resource": ae})
    prov = _provenance(pack)
    entries.append({"fullUrl": f"urn:uuid:{prov['id']}", "resource": prov})
    return {
        "resourceType": "Bundle",
        "id": _id("bundle", f"{stream}:{subject}"),
        "type": bundle_type,
        "timestamp": pack.get("generated_at"),
        "meta": {
            "tag": [
                {"system": f"{NS}/tag", "code": "case_evidence"},
                {"system": f"{NS}/stream", "code": stream},
            ]
        },
        "entry": entries,
    }


def write_fhir_bundle(pack: dict, path) -> str:
    from pathlib import Path

    bundle = case_to_fhir_bundle(pack)
    out = Path(path)
    if out.suffix.lower() != ".json":
        out = out.with_suffix(".json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return str(out)
