"""Case evidence packs: timeline, findings and inclusion proofs for one subject.

Auditors and customers can keep a single JSON (or a folder of files) that
re-states what happened for a case and carries Merkle inclusion proofs against
the latest checkpoint — without needing the full stream.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .client import Verdictlog, VerdictlogError
from .profiles import PROFILES, group_subjects, summarize


def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _record_items(records: list[dict]) -> list[dict]:
    """Flatten ledger records into the shape profiles.group_subjects expects."""
    items = []
    for r in records:
        entry = r["entry"]
        items.append(
            {
                "seq": entry["seq"],
                "received_at": entry["received_at"],
                "org": entry.get("org"),
                "stream": entry.get("stream"),
                "event": entry["event"],
                "entry_hash": r["entry_hash"],
                "leaf_hash": r["leaf_hash"],
                "key_id": r["key_id"],
                "signature": r["signature"],
                "record": r,
            }
        )
    return items


def build_case_pack(
    records: list[dict],
    *,
    subject: str,
    stream: str,
    profile_name: str | None = None,
    checkpoint: dict | None = None,
    inclusion_proofs: dict[int, dict] | None = None,
    ledger_keys: dict[str, str] | None = None,
    base_url: str | None = None,
) -> dict[str, Any]:
    """Build a portable evidence pack for one subject from already-fetched records."""
    items = _record_items(records)
    subjects = group_subjects(items)
    case = subjects.get(subject)
    if case is None:
        raise KeyError(f"no events for subject {subject!r} in stream {stream!r}")

    # Include reviewer context events that apply (enrollment / credentials referenced by this case).
    ctx_seqs: set[int] = set()
    for rid, enrollments in case["ctx"]["keys"].items():
        if any(r.get("actor", {}).get("id") == rid for r in case["reviews"]) or any(
            v["event"].get("actor", {}).get("id") == rid for v in case["views"]
        ):
            ctx_seqs.update(seq for seq, _ in enrollments)
    for rid, creds in case["ctx"]["credentials"].items():
        if any(r.get("actor", {}).get("id") == rid for r in case["reviews"]):
            ctx_seqs.update(seq for seq, _ in creds)

    timeline = []
    for item in items:
        ev = item["event"]
        if ev["subject"] == subject or item["seq"] in ctx_seqs:
            timeline.append(
                {
                    "seq": item["seq"],
                    "received_at": item["received_at"],
                    "type": ev["type"],
                    "actor": ev.get("actor"),
                    "outcome": ev.get("outcome"),
                    "event": ev,
                    "entry_hash": item["entry_hash"],
                    "leaf_hash": item["leaf_hash"],
                    "key_id": item["key_id"],
                    "signature": item["signature"],
                }
            )

    profile_name = profile_name or "generic.v1"
    profile = PROFILES.get(profile_name)
    findings = []
    summary = None
    if profile is not None:
        summary = summarize(profile, items)
        for f in summary.get("findings", []):
            if subject in f.get("subjects", []):
                findings.append(
                    {
                        "rule": f["rule"],
                        "title": f["title"],
                        "severity": f["severity"],
                        "reference": f.get("reference"),
                        "description": f.get("description"),
                    }
                )

    proofs = inclusion_proofs or {}
    pack = {
        "v": 1,
        "kind": "case_evidence",
        "generated_at": _utcnow(),
        "base_url": base_url,
        "stream": stream,
        "subject": subject,
        "profile": profile_name,
        "timeline": timeline,
        "proposed": case["proposed"],
        "reviews": case["reviews"],
        "final": case["final"],
        "notified": case["notified"],
        "external_review": case["external_review"],
        "findings": findings,
        "checkpoint": checkpoint,
        "inclusion_proofs": [proofs[item["seq"]] for item in timeline if item["seq"] in proofs],
        "ledger_keys": ledger_keys or {},
        "report_summary": None
        if summary is None
        else {
            "profile": summary.get("profile"),
            "profile_version": summary.get("profile_version"),
            "subjects": summary.get("subjects"),
            "finalized": summary.get("finalized"),
            "adverse": summary.get("adverse"),
        },
    }
    return pack


def fetch_case_pack(
    client: Verdictlog,
    stream: str,
    subject: str,
    *,
    with_proofs: bool = True,
    profile_name: str | None = None,
) -> dict[str, Any]:
    """Fetch a stream and build an evidence pack for one subject."""
    records = client.records(stream)
    streams = {s["name"]: s for s in client.streams()}
    st = streams.get(stream)
    if st is None:
        raise VerdictlogError(404, f"stream {stream!r} not found")
    profile_name = profile_name or st.get("profile") or "generic.v1"

    checkpoint = None
    try:
        checkpoint = client._request("GET", f"/v1/streams/{stream}/checkpoints/latest")
    except VerdictlogError as e:
        if e.status != 404:
            raise

    items = _record_items(records)
    subjects = group_subjects(items)
    if subject not in subjects:
        raise KeyError(f"no events for subject {subject!r} in stream {stream!r}")

    inclusion_proofs: dict[int, dict] = {}
    if with_proofs and checkpoint is not None:
        case = subjects[subject]
        seqs = {item["seq"] for item in case["events"]}
        # Also prove enrollment / credential context rows used by this case.
        for rid, enrollments in case["ctx"]["keys"].items():
            if any(r.get("actor", {}).get("id") == rid for r in case["reviews"]):
                seqs.update(seq for seq, _ in enrollments)
        for rid, creds in case["ctx"]["credentials"].items():
            if any(r.get("actor", {}).get("id") == rid for r in case["reviews"]):
                seqs.update(seq for seq, _ in creds)
        tree_size = checkpoint["body"]["tree_size"]
        for seq in sorted(seqs):
            if seq > tree_size:
                continue
            try:
                inclusion_proofs[seq] = client.inclusion_proof(stream, seq, tree_size=tree_size)
            except VerdictlogError:
                continue

    return build_case_pack(
        records,
        subject=subject,
        stream=stream,
        profile_name=profile_name,
        checkpoint=checkpoint,
        inclusion_proofs=inclusion_proofs,
        ledger_keys=client.public_keys(),
        base_url=client.base_url,
    )


def write_case_pack(pack: dict[str, Any], out: str | Path, *, format: str = "json") -> Path:
    """Write a case pack as JSON, a folder of files, or a FHIR R4 Bundle."""
    out = Path(out)
    if format == "fhir":
        from .fhir import write_fhir_bundle

        return Path(write_fhir_bundle(pack, out))
    if format == "dir":
        out.mkdir(parents=True, exist_ok=True)
        (out / "case.json").write_text(
            json.dumps(pack, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        (out / "timeline.json").write_text(
            json.dumps(pack["timeline"], indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        (out / "findings.json").write_text(
            json.dumps(pack["findings"], indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        if pack.get("checkpoint"):
            (out / "checkpoint.json").write_text(
                json.dumps(pack["checkpoint"], indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )
        if pack.get("inclusion_proofs"):
            (out / "inclusion_proofs.json").write_text(
                json.dumps(pack["inclusion_proofs"], indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )
        (out / "README.txt").write_text(
            "Verdictlog case evidence pack\n"
            f"subject: {pack['subject']}\n"
            f"stream:  {pack['stream']}\n"
            f"generated_at: {pack['generated_at']}\n\n"
            "case.json             full pack\n"
            "timeline.json         ordered events for this case\n"
            "findings.json         compliance rules that hit this subject\n"
            "checkpoint.json       latest signed Merkle checkpoint (if any)\n"
            "inclusion_proofs.json Merkle inclusion proofs for case records\n"
            "\nVerify the stream with: verdictlog verify --base ... --stream ...\n",
            encoding="utf-8",
        )
        return out

    if out.suffix.lower() != ".json":
        out = out.with_suffix(".json") if out.suffix == "" else out
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(pack, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return out


def format_case_text(pack: dict[str, Any]) -> str:
    """Human-readable case summary for the terminal."""
    lines = [
        f"case {pack['subject']}  stream={pack['stream']}  profile={pack['profile']}",
        f"generated {pack['generated_at']}",
        "",
        "Timeline:",
    ]
    for step in pack["timeline"]:
        actor = step.get("actor") or {}
        who = f"{actor.get('type', '?')}:{actor.get('id', '?')}"
        outcome = f" → {step['outcome']}" if step.get("outcome") else ""
        lines.append(f"  #{step['seq']:<5} {step['received_at']}  {step['type']:<22} {who}{outcome}")
    if pack["findings"]:
        lines.append("")
        lines.append("Findings:")
        for f in pack["findings"]:
            ref = f" ({f['reference']})" if f.get("reference") else ""
            lines.append(f"  [{f['severity']}] {f['title']}{ref}")
    else:
        lines.append("")
        lines.append("Findings: none for this subject")
    cp = pack.get("checkpoint")
    if cp:
        body = cp.get("body", cp)
        lines.append("")
        lines.append(
            f"Checkpoint: tree_size={body.get('tree_size')} root={str(body.get('root_hash', ''))[:16]}…"
        )
        cos = cp.get("cosignatures") or []
        if cos:
            lines.append(f"  witness cosignatures: {len(cos)}")
    proofs = pack.get("inclusion_proofs") or []
    if proofs:
        lines.append(f"Inclusion proofs: {len(proofs)} record(s)")
    return "\n".join(lines) + "\n"
