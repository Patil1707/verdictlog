"""US hiring screening — human oversight basics (community pack)."""
from __future__ import annotations

from verdictlog.profiles import Profile, Rule

RUBBER_STAMP_MS = 60_000
HIRING_ROLES = {"recruiter", "hiring_manager", "hr", "compliance", "interviewer"}
ADVERSE = {"reject"}


def _is_adverse(case):
    return case.get("final") is not None and case["final"].get("outcome") in ADVERSE


def _reject_without_human(case):
    return _is_adverse(case) and not case["reviews"]


def _rubber_stamp(case):
    return any(
        (r.get("duration_ms") is not None and r["duration_ms"] < RUBBER_STAMP_MS)
        for r in case["reviews"]
    )


def _reject_not_notified(case):
    return _is_adverse(case) and not case["notified"]


def _ai_only_final(case):
    final = case.get("final") or {}
    actor = final.get("actor") or {}
    return _is_adverse(case) and actor.get("type") == "ai"


PROFILE = Profile(
    name="us.hiring.screening.v1",
    description="Community pack: human oversight for AI-assisted hiring adverse decisions",
    version="2026.1",
    tier="community",
    outcomes={"advance", "reject", "hold", "refer"},
    human_roles=HIRING_ROLES,
    rules=[
        Rule(
            "reject_without_human",
            "Adverse hiring decision with no human review",
            "high",
            _reject_without_human,
            reference="EEOC / NYC AEDT-style human oversight (illustrative)",
        ),
        Rule(
            "rubber_stamp_review",
            "Human review under 60 seconds",
            "medium",
            _rubber_stamp,
            reference="Internal QA (illustrative)",
        ),
        Rule(
            "reject_not_notified",
            "Adverse decision with no applicant notification recorded",
            "medium",
            _reject_not_notified,
            reference="Internal process (illustrative)",
        ),
        Rule(
            "ai_only_adverse_final",
            "Adverse final decision finalized by AI alone",
            "high",
            _ai_only_final,
            reference="Human-in-the-loop expectation (illustrative)",
        ),
    ],
)
