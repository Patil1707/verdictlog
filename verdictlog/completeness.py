"""Completeness checks: compare expected case IDs against what the ledger holds.

A transparency log cannot prove events that were never written. This report
makes the gap visible: given a list (or count) of cases your system of record
says exist, show which ones are missing from Verdictlog, which are present,
and basic coverage stats.

    from verdictlog.completeness import compare_subjects, format_completeness

    report = compare_subjects(ledger_subjects, expected_subjects)
    print(format_completeness(report))
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime, timezone


def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def subjects_from_records(records: list[dict]) -> set[str]:
    """Unique event subjects in a stream (skips reviewer enrollment subjects optionally kept)."""
    out: set[str] = set()
    for r in records:
        ev = r.get("entry", r).get("event", r.get("event", {}))
        t = ev.get("type")
        if t in ("reviewer.enrolled", "credential.verified"):
            continue
        sub = ev.get("subject")
        if sub:
            out.add(sub)
    return out


def compare_subjects(
    ledger_subjects: Iterable[str],
    expected_subjects: Iterable[str] | None = None,
    *,
    expected_count: int | None = None,
    stream: str | None = None,
) -> dict:
    """Build a completeness report.

    Provide either `expected_subjects` (authoritative ID list) or
    `expected_count` (when you only know how many cases should exist).
    """
    have = set(ledger_subjects)
    report: dict = {
        "v": 1,
        "kind": "completeness",
        "generated_at": _utcnow(),
        "stream": stream,
        "ledger_subjects": len(have),
        "present": [],
        "missing": [],
        "unexpected": [],
        "expected_count": expected_count,
        "coverage": None,
        "notes": [
            "A missing subject means no decision events were recorded for it — "
            "omission at the boundary, not a broken hash chain.",
        ],
    }
    if expected_subjects is not None:
        expect = set(expected_subjects)
        report["expected_count"] = len(expect)
        report["present"] = sorted(have & expect)
        report["missing"] = sorted(expect - have)
        report["unexpected"] = sorted(have - expect)
        if expect:
            report["coverage"] = round(len(report["present"]) / len(expect), 4)
    elif expected_count is not None:
        report["expected_count"] = expected_count
        if expected_count > 0:
            report["coverage"] = round(min(len(have), expected_count) / expected_count, 4)
        report["notes"].append(
            "Only a count was provided: present/missing IDs cannot be listed. "
            "Pass an expected subject file for a precise gap list."
        )
        if len(have) < expected_count:
            report["missing_count"] = expected_count - len(have)
        elif len(have) > expected_count:
            report["unexpected_count"] = len(have) - expected_count
    else:
        report["notes"].append("No expected subjects or count given; report is ledger-only.")
    return report


def format_completeness(report: dict) -> str:
    lines = [
        f"completeness  stream={report.get('stream') or '?'}  generated {report['generated_at']}",
        f"ledger subjects: {report['ledger_subjects']}",
    ]
    if report.get("expected_count") is not None:
        lines.append(f"expected:      {report['expected_count']}")
    if report.get("coverage") is not None:
        lines.append(f"coverage:      {report['coverage']:.1%}")
    if report.get("missing"):
        lines.append(f"missing ({len(report['missing'])}):")
        for s in report["missing"][:50]:
            lines.append(f"  - {s}")
        if len(report["missing"]) > 50:
            lines.append(f"  … {len(report['missing']) - 50} more")
    if report.get("unexpected"):
        lines.append(f"unexpected on ledger ({len(report['unexpected'])}):")
        for s in report["unexpected"][:50]:
            lines.append(f"  - {s}")
    if report.get("missing_count"):
        lines.append(f"shortfall vs expected count: {report['missing_count']}")
    return "\n".join(lines) + "\n"
