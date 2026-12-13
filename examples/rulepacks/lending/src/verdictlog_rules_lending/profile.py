"""US consumer lending — adverse-action logging basics (community pack)."""
from __future__ import annotations

from verdictlog.profiles import Profile, Rule, is_adverse

RUBBER_STAMP_MS = 60_000
LENDING_ROLES = {"underwriter", "credit_officer", "compliance", "manager", "analyst"}


def _adverse_without_human(case):
    return is_adverse(case) and not case["reviews"]


def _rubber_stamp(case):
    return any(
        (r.get("duration_ms") is not None and r["duration_ms"] < RUBBER_STAMP_MS)
        for r in case["reviews"]
    )


def _adverse_not_notified(case):
    return is_adverse(case) and not case["notified"]


def _deny_without_reason_codes(case):
    """Final deny/partial should carry reason codes in attrs or reasons."""
    if not is_adverse(case):
        return False
    final = case["final"] or {}
    reasons = final.get("reasons") or []
    attrs = final.get("attrs") or {}
    codes = attrs.get("reason_codes") or attrs.get("adverse_action_codes")
    return not reasons and not codes


PROFILE = Profile(
    name="us.lending.adverse_action.v1",
    description="Community pack: basic adverse-action logging for AI-assisted lending decisions",
    version="2026.1",
    tier="community",
    outcomes={"approve", "deny", "partial", "pend", "refer"},
    human_roles=LENDING_ROLES,
    rules=[
        Rule(
            "adverse_without_human",
            "Adverse action with no human review",
            "high",
            _adverse_without_human,
            reference="ECOA / Reg B adverse-action process (illustrative)",
            description="A deny or partial outcome should include at least one human review event.",
        ),
        Rule(
            "rubber_stamp_review",
            "Human review under 60 seconds",
            "medium",
            _rubber_stamp,
            reference="Internal fair-lending QA (illustrative)",
        ),
        Rule(
            "adverse_not_notified",
            "Adverse action with no applicant notification recorded",
            "high",
            _adverse_not_notified,
            reference="ECOA / Reg B notice timing (illustrative)",
        ),
        Rule(
            "deny_without_reason_codes",
            "Adverse final decision missing reason codes",
            "medium",
            _deny_without_reason_codes,
            reference="FCRA / Reg B reason disclosure (illustrative)",
            description="Put codes in event.reasons or attrs.reason_codes / attrs.adverse_action_codes.",
        ),
    ],
)
