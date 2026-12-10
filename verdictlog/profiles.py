"""Industry profiles: allowed values plus compliance rules over a stream.

A profile is chosen when a stream is created. Ingest validates events
against it; the report runs its rules over the verified records.
"""
from __future__ import annotations

from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from statistics import median
from typing import Callable

from .schema import Event


@dataclass
class Rule:
    key: str
    title: str
    severity: str  # "high" | "medium" | "low"
    check: Callable[[dict], bool]


@dataclass
class Profile:
    name: str
    description: str
    outcomes: set[str] | None = None
    human_roles: set[str] | None = None
    rules: list[Rule] = field(default_factory=list)

    def validate(self, ev: Event) -> None:
        if self.outcomes is not None and ev.outcome is not None and ev.outcome not in self.outcomes:
            raise ValueError(f"outcome '{ev.outcome}' not allowed by profile {self.name}: {sorted(self.outcomes)}")
        if self.human_roles is not None and ev.actor.type == "human":
            if ev.actor.role not in self.human_roles:
                raise ValueError(f"human role '{ev.actor.role}' not allowed by profile {self.name}: "
                                 f"{sorted(self.human_roles)}")


def group_subjects(events: list[dict]) -> "OrderedDict[str, dict]":
    """events: [{"seq", "received_at", "event"}] in seq order -> per-subject view."""
    subjects: OrderedDict[str, dict] = OrderedDict()
    for item in events:
        ev = item["event"]
        s = subjects.setdefault(ev["subject"], {"subject": ev["subject"], "events": [], "proposed": None,
                                                "reviews": [], "final": None, "notified": False})
        s["events"].append(item)
        t = ev["type"]
        if t == "decision.proposed" and ev["actor"]["type"] == "ai":
            s["proposed"] = ev
        elif t == "decision.reviewed":
            s["reviews"].append(ev)
        elif t == "decision.finalized":
            s["final"] = ev
        elif t == "decision.notified":
            s["notified"] = True
    return subjects


# ---------- US prior authorization ----------
PA_CLINICAL = {"physician", "nurse", "pharmacist", "psychologist", "dentist"}
RUBBER_STAMP_MS = 60_000


def _is_adverse(s):
    return s["final"] is not None and s["final"]["outcome"] in ("deny", "partial")


def _denied_without_clinician(s):
    if not _is_adverse(s):
        return False
    return s["final"]["actor"]["type"] != "human" or not any(r["actor"].get("role") in PA_CLINICAL for r in s["reviews"])


def _non_clinical_reviewer(s):
    return _is_adverse(s) and any(r["actor"].get("role") not in PA_CLINICAL for r in s["reviews"])


def _rubber_stamp(s):
    if not (_is_adverse(s) and s["proposed"] and s["proposed"]["outcome"] in ("deny", "partial")):
        return False
    return any(r["outcome"] == s["proposed"]["outcome"] and r.get("duration_ms") is not None
               and r["duration_ms"] < RUBBER_STAMP_MS for r in s["reviews"])


def _not_notified(s):
    return s["final"] is not None and not s["notified"]


PRIOR_AUTH = Profile(
    name="us.prior_auth.v1",
    description="US health plan prior authorization / utilization management with AI assistance",
    outcomes={"approve", "deny", "partial", "pend"},
    human_roles=PA_CLINICAL | {"non_clinical"},
    rules=[
        Rule("adverse_without_clinician", "Denial not decided by a licensed clinician", "high", _denied_without_clinician),
        Rule("non_clinical_reviewer", "Denial reviewed by a non-clinician", "high", _non_clinical_reviewer),
        Rule("rubber_stamp", "Clinician agreed with an AI denial in under 60 seconds", "medium", _rubber_stamp),
        Rule("not_notified", "Decision finalized but member not notified", "medium", _not_notified),
    ],
)

GENERIC = Profile(name="generic.v1", description="Any AI-assisted decision; no industry rules")

PROFILES = {p.name: p for p in (GENERIC, PRIOR_AUTH)}


def summarize(profile: Profile, events: list[dict]) -> dict:
    subjects = group_subjects(events)
    finals = [s for s in subjects.values() if s["final"]]
    adverse = [s for s in finals if _is_adverse(s)]
    review_ms = [r["duration_ms"] for s in subjects.values() for r in s["reviews"] if r.get("duration_ms") is not None]
    overrides = sum(1 for s in subjects.values() if s["proposed"] and s["reviews"]
                    and s["reviews"][-1]["outcome"] != s["proposed"]["outcome"])
    versions = Counter(f'{s["proposed"]["actor"]["model"]} {s["proposed"]["actor"]["model_version"]}'
                       for s in subjects.values() if s["proposed"])
    findings = []
    for rule in profile.rules:
        hits = [s["subject"] for s in subjects.values() if rule.check(s)]
        findings.append({"rule": rule.key, "title": rule.title, "severity": rule.severity,
                         "count": len(hits), "subjects": hits[:200]})
    return {
        "profile": profile.name, "subjects": len(subjects), "finalized": len(finals),
        "outcomes": dict(Counter(s["final"]["outcome"] for s in finals)),
        "adverse": len(adverse),
        "adverse_ai_involved": sum(1 for s in adverse if s["proposed"]),
        "human_overrides_of_ai": overrides,
        "median_review_ms": int(median(review_ms)) if review_ms else None,
        "model_versions": dict(versions),
        "findings": findings,
    }
