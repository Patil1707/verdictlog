"""Industry profiles: allowed values plus compliance rules over a stream.

A profile is chosen when a stream is created. Ingest validates events
against it; the report runs its rules over the verified records.

Built in: generic.v1, us.prior_auth.v1 (the community baseline) and
us.prior_auth.v2 (v1 plus proof of clinical review: reviewer signatures,
NPI and state licence checks, and evidence viewed). More
profiles ("rule packs") can be installed as separate Python packages that
declare an entry point in the `verdictlog.profiles` group; they are picked up
automatically at start-up. See docs/RULE_PACKS.md.
"""

from __future__ import annotations

import logging
from collections import Counter, OrderedDict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from importlib.metadata import entry_points
from statistics import median

from .reviewers import attestation_key, enrollment_key, verify_attestation
from .schema import DECISION_TYPES, Event

log = logging.getLogger("verdictlog.profiles")
ENTRY_POINT_GROUP = "verdictlog.profiles"


@dataclass
class Rule:
    key: str
    title: str
    severity: str  # "high" | "medium" | "low"
    check: Callable[[dict], bool]
    reference: str | None = (
        None  # the law or policy this rule maps to, e.g. "Cal. Health & Safety Code 1367.01"
    )
    description: str | None = None


@dataclass
class Profile:
    name: str
    description: str
    outcomes: set[str] | None = None
    human_roles: set[str] | None = None
    rules: list[Rule] = field(default_factory=list)
    version: str = "1"
    tier: str = "community"  # "community" (built in) or the pack's own label, e.g. "commercial"
    source: str = "verdictlog"  # the package that provided it

    def validate(self, ev: Event) -> None:
        if (
            self.outcomes is not None
            and ev.type in DECISION_TYPES
            and ev.outcome is not None
            and ev.outcome not in self.outcomes
        ):
            raise ValueError(
                f"outcome '{ev.outcome}' not allowed by profile {self.name}: {sorted(self.outcomes)}"
            )
        if (
            self.human_roles is not None
            and ev.actor.type == "human"
            and ev.actor.role not in self.human_roles
        ):
            raise ValueError(
                f"human role '{ev.actor.role}' not allowed by profile {self.name}: {sorted(self.human_roles)}"
            )


REVIEWER_EVENTS = ("reviewer.enrolled", "credential.verified")


def group_subjects(events: list[dict]) -> OrderedDict[str, dict]:
    """events: [{"seq", "received_at", "event"}] in seq order -> per-subject view.

    Reviewer enrolment and credential events describe people, not cases: they
    go into a shared context (every subject view links to it as s["ctx"])."""
    ctx: dict = {"keys": {}, "credentials": {}, "org": None, "stream": None}
    subjects: OrderedDict[str, dict] = OrderedDict()
    for item in events:
        ev = item["event"]
        ctx["org"] = ctx["org"] or item.get("org")
        ctx["stream"] = ctx["stream"] or item.get("stream")
        t = ev["type"]
        if t == "reviewer.enrolled":
            ctx["keys"].setdefault(ev["subject"], []).append((item["seq"], ev["attrs"]))
            continue
        if t == "credential.verified":
            ctx["credentials"].setdefault(ev["subject"], []).append((item["seq"], ev))
            continue
        s = subjects.setdefault(
            ev["subject"],
            {
                "subject": ev["subject"],
                "events": [],
                "proposed": None,
                "reviews": [],
                "review_items": [],
                "views": [],
                "final": None,
                "notified": False,
                "external_review": None,
                "ctx": ctx,
            },
        )
        s["events"].append(item)
        if t == "decision.proposed" and ev["actor"]["type"] == "ai":
            s["proposed"] = ev
        elif t == "decision.reviewed":
            s["reviews"].append(ev)
            s["review_items"].append(item)
        elif t == "review.evidence_viewed":
            s["views"].append(item)
        elif t == "decision.finalized":
            s["final"] = ev
        elif t == "decision.notified":
            s["notified"] = True
        elif t == "action.executed" and ev.get("outcome") in EXTERNAL_REVIEW_OUTCOMES:
            s["external_review"] = ev["outcome"]
    return subjects


# An action.executed event with one of these outcomes records an outside review of the decision,
# such as an appeal or a state independent medical review.
EXTERNAL_REVIEW_OUTCOMES = ("overturned", "upheld")


# ---------- US prior authorization ----------
PA_CLINICAL = {"physician", "nurse", "pharmacist", "psychologist", "dentist"}
RUBBER_STAMP_MS = 60_000
LATE_RECORD = timedelta(hours=48)  # an event recorded this long after it says it happened is flagged
# Review time the ledger saw for itself. An event counts as "sent live" when the ledger received it within
# LIVE_WINDOW of the time it says it happened (or it gives no time of its own). For a clinical review whose
# reviewer's evidence view and review were both sent live, the gap between the two received_at times is
# measured on the ledger's clock, which the integration can't set. A claimed duration_ms longer than that
# by more than CLAIM_TOLERANCE is flagged.
LIVE_WINDOW = timedelta(minutes=2)
CLAIM_TOLERANCE_MS = 60_000


def is_adverse(s):
    return s["final"] is not None and s["final"]["outcome"] in ("deny", "partial")


def _denied_without_clinician(s):
    if not is_adverse(s):
        return False
    return s["final"]["actor"]["type"] != "human" or not any(
        r["actor"].get("role") in PA_CLINICAL for r in s["reviews"]
    )


def _non_clinical_reviewer(s):
    return is_adverse(s) and any(r["actor"].get("role") not in PA_CLINICAL for r in s["reviews"])


def _rubber_stamp(s):
    if not (is_adverse(s) and s["proposed"] and s["proposed"]["outcome"] in ("deny", "partial")):
        return False
    return any(
        r["outcome"] == s["proposed"]["outcome"]
        and r.get("duration_ms") is not None
        and r["duration_ms"] < RUBBER_STAMP_MS
        for r in s["reviews"]
    )


def _not_notified(s):
    return s["final"] is not None and not s["notified"]


# ---------- proof of clinical review (v2) ----------
def _parse_ts(value: str | None):
    """A timestamp as an aware datetime, or None if missing or unreadable (never raises: one bad
    value must not take the whole report down)."""
    if not value or not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _clinical_review_items(s):
    return [it for it in s["review_items"] if it["event"]["actor"].get("role") in PA_CLINICAL]


def _sent_live(item) -> bool:
    received = _parse_ts(item.get("received_at"))
    if received is None:
        return False
    if not item["event"].get("occurred_at"):
        return True  # no time of its own: the ledger's receipt time is the time
    happened = _parse_ts(item["event"]["occurred_at"])
    return happened is not None and abs(received - happened) <= LIVE_WINDOW


def ledger_review_ms(item, s) -> int | None:
    """Milliseconds between the ledger receiving this reviewer's first evidence view of the case and
    receiving their review, both sent live; None when the ledger can't time the review itself."""
    if not _sent_live(item):
        return None
    who = item["event"]["actor"]["id"]
    views = [v for v in s["views"] if v["seq"] < item["seq"] and v["event"]["actor"]["id"] == who]
    if not views or not _sent_live(views[0]):
        return None
    start, end = _parse_ts(views[0]["received_at"]), _parse_ts(item["received_at"])
    return max(0, int((end - start).total_seconds() * 1000))


def _review_ms(item, s) -> int | None:
    """The shorter of the claimed review time and the time the ledger measured (whichever exist)."""
    known = [ms for ms in (item["event"].get("duration_ms"), ledger_review_ms(item, s)) if ms is not None]
    return min(known) if known else None


def _signed_by_enrolled_key(item, ctx) -> bool:
    """Signed by a key (Ed25519 or passkey) enrolled for this reviewer earlier in the log, with every
    check passing: signature, and for passkeys the challenge, user verification, credential, RP ID, origin."""
    ev = item["event"]
    att = ev.get("attestation")
    if not att:
        return False
    key = attestation_key(att)
    org, stream = ctx.get("org"), ctx.get("stream")
    if not org or not stream:
        return False
    return any(
        seq < item["seq"] and enrollment_key(attrs) == key and verify_attestation(ev, org, stream, attrs)
        for seq, attrs in ctx["keys"].get(ev["actor"]["id"], [])
    )


def _current_check(item, ctx, kind: str, state: str | None = None) -> bool:
    """The reviewer's latest earlier check of this kind (and state) is verified and unexpired at review time."""
    ev = item["event"]
    checks = [
        c
        for seq, c in ctx["credentials"].get(ev["actor"]["id"], [])
        if seq < item["seq"]
        and c.get("attrs", {}).get("check", "npi") == kind
        and (state is None or c.get("attrs", {}).get("license_state") == state)
    ]
    if not checks or checks[-1]["outcome"] != "verified":
        return False
    raw_expiry = checks[-1].get("attrs", {}).get("expires_at")
    expires = _parse_ts(raw_expiry)
    if raw_expiry and expires is None:  # an expiry we can't read is not a current check
        return False
    when = _parse_ts(ev.get("occurred_at") or item.get("received_at"))
    return expires is None or when is None or when <= expires


def _credentialed_at_review(item, ctx) -> bool:
    return _current_check(item, ctx, "npi")


def _jurisdiction(s) -> str | None:
    for ev in (s["final"], s["proposed"]):
        if ev and ev.get("attrs", {}).get("jurisdiction"):
            return ev["attrs"]["jurisdiction"].upper()
    return None


def _viewed_evidence_first(item, s) -> bool:
    who = item["event"]["actor"]["id"]
    return any(v["seq"] < item["seq"] and v["event"]["actor"]["id"] == who for v in s["views"])


def _short_clinical_review(s):
    if not (is_adverse(s) and s["proposed"] and s["proposed"]["outcome"] in ("deny", "partial")):
        return False
    return any(
        it["event"]["outcome"] == s["proposed"]["outcome"]
        and (ms := _review_ms(it, s)) is not None
        and ms < RUBBER_STAMP_MS
        for it in _clinical_review_items(s)
    )


def _claimed_time_unsupported(s):
    for it in _clinical_review_items(s) if is_adverse(s) else []:
        claimed, measured = it["event"].get("duration_ms"), ledger_review_ms(it, s)
        if claimed is not None and measured is not None and claimed > measured + CLAIM_TOLERANCE_MS:
            return True
    return False


def _adverse_clinical(s):
    """Clinical reviews that agree with the final adverse decision. A clinician's review only
    supports a denial if it is a denial: a signed "approve" must not cover a "deny"."""
    if not is_adverse(s):
        return []
    return [it for it in _clinical_review_items(s) if it["event"]["outcome"] == s["final"]["outcome"]]


def _denied_without_agreeing_clinician(s):
    return is_adverse(s) and (s["final"]["actor"]["type"] != "human" or not _adverse_clinical(s))


def _final_contradicts_clinician(s):
    items = _clinical_review_items(s) if is_adverse(s) else []
    return bool(items) and items[-1]["event"]["outcome"] != s["final"]["outcome"]


def _review_time_missing(s):
    if not (is_adverse(s) and s["proposed"] and s["proposed"]["outcome"] == s["final"]["outcome"]):
        return False
    items = _adverse_clinical(s)
    return bool(items) and all(
        it["event"].get("duration_ms") is None and ledger_review_ms(it, s) is None for it in items
    )


def _late_record(s):
    for it in s["events"]:
        happened, received = _parse_ts(it["event"].get("occurred_at")), _parse_ts(it.get("received_at"))
        if happened and received and received - happened > LATE_RECORD:
            return True
    return False


def _unsigned_review(s):
    items = _adverse_clinical(s)
    return bool(items) and not any(_signed_by_enrolled_key(it, s["ctx"]) for it in items)


def _uncredentialed_reviewer(s):
    items = _adverse_clinical(s)
    return bool(items) and not any(_credentialed_at_review(it, s["ctx"]) for it in items)


def _unlicensed_reviewer(s):
    items = _adverse_clinical(s)
    state = _jurisdiction(s)
    return bool(items) and not any(_current_check(it, s["ctx"], "state_license", state) for it in items)


def _no_evidence_viewed(s):
    items = _adverse_clinical(s)
    return bool(items) and not any(_viewed_evidence_first(it, s) for it in items)


PRIOR_AUTH = Profile(
    name="us.prior_auth.v1",
    description=(
        "Community baseline for US health plan prior authorization with AI assistance: four starter "
        "checks for testing and self-hosting. Not mapped to a specific state law; not legal advice."
    ),
    outcomes={"approve", "deny", "partial", "pend"},
    human_roles=PA_CLINICAL | {"non_clinical"},
    rules=[
        Rule(
            "adverse_without_clinician",
            "Denial not decided by a licensed clinician",
            "high",
            _denied_without_clinician,
        ),
        Rule("non_clinical_reviewer", "Denial reviewed by a non-clinician", "high", _non_clinical_reviewer),
        Rule(
            "rubber_stamp", "Clinician agreed with an AI denial in under 60 seconds", "medium", _rubber_stamp
        ),
        Rule("not_notified", "Decision finalized but member not notified", "medium", _not_notified),
    ],
)

PRIOR_AUTH_V2 = Profile(
    name="us.prior_auth.v2",
    description=(
        "Community baseline v2: the v1 checks plus proof of clinical review. Each denial's clinical "
        "review should be signed with the reviewer's own enrolled key (passkey or Ed25519), made by a "
        "reviewer with a current NPI check and a current state licence check (in the case's "
        "jurisdiction, if given), and preceded by the reviewer opening the case evidence. "
        "Findings are signals to investigate, not legal conclusions; not legal advice."
    ),
    outcomes=PRIOR_AUTH.outcomes,
    human_roles=PRIOR_AUTH.human_roles,
    version="2",
    rules=[
        Rule(
            "adverse_without_clinician",
            "Denial not decided by a licensed clinician",
            "high",
            _denied_without_agreeing_clinician,
            description="No clinician's review agrees with the final denial, "
            "or the final decision was not made by a person.",
        ),
        PRIOR_AUTH.rules[1],
        Rule(
            "final_contradicts_clinician",
            "Denial finalized against the clinician's last review",
            "high",
            _final_contradicts_clinician,
            description="The latest clinical review said something other than "
            "the final decision (for example the clinician approved).",
        ),
        Rule(
            "rubber_stamp",
            "Short review: clinician agreed with an AI denial in under 60 seconds",
            "medium",
            _short_clinical_review,
            description="Uses the shorter of the claimed review time and the time the "
            "ledger measured. A short review is a signal to look closer, not "
            "proof the review was inadequate.",
        ),
        Rule(
            "review_time_unsupported",
            "Claimed review time is longer than the ledger observed",
            "high",
            _claimed_time_unsupported,
            description="The review's duration_ms is more than a minute longer than "
            "the time between the ledger receiving the reviewer's first "
            "evidence view and their review (both sent live). The "
            "ledger's clock can't be set by the integration.",
        ),
        Rule(
            "review_time_missing",
            "Review time not recorded for a denial's clinical review",
            "low",
            _review_time_missing,
            description="No duration_ms, and the ledger couldn't time the review itself "
            "(evidence view and review not sent live).",
        ),
        PRIOR_AUTH.rules[3],
        Rule(
            "unsigned_review",
            "Denial's clinical review not signed by the reviewer's enrolled key",
            "high",
            _unsigned_review,
            description="Without the reviewer's own signature the record shows the system "
            "said a clinician decided, not that the clinician did.",
        ),
        Rule(
            "uncredentialed_reviewer",
            "Reviewer's NPI check missing, failed or expired at the time of review",
            "high",
            _uncredentialed_reviewer,
            description="Identity check against the NPI registry. An NPI "
            "alone does not show the reviewer is licensed.",
        ),
        Rule(
            "unlicensed_reviewer",
            "No current state licence verification for the reviewer at the time of review",
            "high",
            _unlicensed_reviewer,
            description="Latest state_license check (in the case's jurisdiction, "
            "when the decision names one) is missing, failed or "
            "expired.",
        ),
        Rule(
            "no_evidence_viewed",
            "Reviewer opened no case evidence before deciding",
            "medium",
            _no_evidence_viewed,
            description="No review.evidence_viewed event by the reviewer for this case before their review.",
        ),
        Rule(
            "late_record",
            "Recorded more than 48 hours after it says it happened",
            "medium",
            _late_record,
            description="The event's own occurred_at is long before the ledger received it. Can be a late batch "
            "upload; can also be backdating. The ledger's received_at is the time it can vouch for.",
        ),
    ],
)

GENERIC = Profile(name="generic.v1", description="Any AI-assisted decision; no industry rules")

BUILTIN = (GENERIC, PRIOR_AUTH, PRIOR_AUTH_V2)
PROFILES: dict[str, Profile] = {p.name: p for p in BUILTIN}


def register_profile(profile: Profile) -> None:
    """Add a profile at runtime. Names are unique; built-in profiles can't be replaced."""
    if not isinstance(profile, Profile):
        raise TypeError(f"expected a Profile, got {type(profile).__name__}")
    if profile.name in PROFILES:
        raise ValueError(f"a profile named {profile.name!r} already exists")
    PROFILES[profile.name] = profile


def _as_profiles(obj) -> Iterable[Profile]:
    if callable(obj) and not isinstance(obj, Profile):
        obj = obj()
    return [obj] if isinstance(obj, Profile) else list(obj)


def load_plugins(eps=None) -> list[str]:
    """Load installed rule packs. A broken pack is logged and skipped; it never stops the server."""
    loaded = []
    for ep in entry_points(group=ENTRY_POINT_GROUP) if eps is None else eps:
        try:
            for p in _as_profiles(ep.load()):
                if p.source == "verdictlog":
                    p.source = getattr(getattr(ep, "dist", None), "name", None) or ep.name
                register_profile(p)
                loaded.append(p.name)
        except Exception as e:  # noqa: BLE001 - a third-party pack must not take the ledger down
            log.warning("skipping rule pack %r: %s", getattr(ep, "name", ep), e)
    return loaded


def describe(profile: Profile) -> dict:
    return {
        "name": profile.name,
        "description": profile.description,
        "version": profile.version,
        "tier": profile.tier,
        "source": profile.source,
        "rules": [
            {
                "key": r.key,
                "title": r.title,
                "severity": r.severity,
                "reference": r.reference,
                "description": r.description,
            }
            for r in profile.rules
        ],
    }


WEIGHTS_CHANGED = (
    "AI recommendations under one model name and version came from different weights (a different "
    "actor.model_digest), so the label alone doesn't say which model decided. Can be a fine-tune, "
    "re-quantization or file swap without a version change. Lists the cases after the first digest."
)


def _model_digests(subjects: dict) -> tuple[dict, list[str]]:
    """{"model version": {digest: cases}} for AI proposals that carry a model_digest, and the cases whose
    digest differs from the first one seen for their label (in log order)."""
    digests: dict[str, Counter] = {}
    first: dict[str, str] = {}
    changed = []
    for s in subjects.values():
        actor = (s["proposed"] or {}).get("actor") or {}
        if not actor.get("model_digest"):
            continue
        label, d = f"{actor['model']} {actor['model_version']}", actor["model_digest"]
        digests.setdefault(label, Counter())[d] += 1
        if first.setdefault(label, d) != d:
            changed.append(s["subject"])
    return {k: dict(v) for k, v in digests.items()}, changed


def summarize(profile: Profile, events: list[dict]) -> dict:
    subjects = group_subjects(events)
    finals = [s for s in subjects.values() if s["final"]]
    adverse = [s for s in finals if is_adverse(s)]
    signed = sum(
        1 for s in subjects.values() for it in s["review_items"] if _signed_by_enrolled_key(it, s["ctx"])
    )
    review_ms = [
        r["duration_ms"] for s in subjects.values() for r in s["reviews"] if r.get("duration_ms") is not None
    ]
    ledger_ms = [
        ms
        for s in subjects.values()
        for it in _clinical_review_items(s)
        if (ms := ledger_review_ms(it, s)) is not None
    ]
    overrides = sum(
        1
        for s in subjects.values()
        if s["proposed"] and s["reviews"] and s["reviews"][-1]["outcome"] != s["proposed"]["outcome"]
    )
    versions = Counter(
        f"{s['proposed']['actor']['model']} {s['proposed']['actor']['model_version']}"
        for s in subjects.values()
        if s["proposed"]
    )
    findings = []
    for rule in profile.rules:
        hits = [s["subject"] for s in subjects.values() if rule.check(s)]
        findings.append(
            {
                "rule": rule.key,
                "title": rule.title,
                "severity": rule.severity,
                "reference": rule.reference,
                "description": rule.description,
                "count": len(hits),
                "subjects": hits[:200],
            }
        )
    digests, weight_changes = _model_digests(subjects)
    if digests:  # only streams that record model digests get this check
        findings.append(
            {
                "rule": "model_weights_changed",
                "title": "Same model version, different weights",
                "severity": "medium",
                "reference": None,
                "description": WEIGHTS_CHANGED,
                "count": len(weight_changes),
                "subjects": weight_changes[:200],
            }
        )
    return {
        "profile": profile.name,
        "profile_version": profile.version,
        "profile_tier": profile.tier,
        "profile_source": profile.source,
        "subjects": len(subjects),
        "finalized": len(finals),
        "outcomes": dict(Counter(s["final"]["outcome"] for s in finals)),
        "adverse": len(adverse),
        "adverse_ai_involved": sum(1 for s in adverse if s["proposed"]),
        "human_overrides_of_ai": overrides,
        "median_review_ms": int(median(review_ms)) if review_ms else None,
        "reviews_timed_by_ledger": len(ledger_ms),
        "median_ledger_review_ms": int(median(ledger_ms)) if ledger_ms else None,
        "model_versions": dict(versions),
        "model_digests": digests,
        "ai_proposals_with_model_digest": sum(sum(c.values()) for c in digests.values()),
        "reviews": sum(len(s["reviews"]) for s in subjects.values()),
        "signed_reviews": signed,
        "enrolled_reviewers": len(next(iter(subjects.values()))["ctx"]["keys"]) if subjects else 0,
        "external_reviews": sum(1 for s in subjects.values() if s["external_review"]),
        "external_overturned": sum(1 for s in subjects.values() if s["external_review"] == "overturned"),
        "findings": findings,
    }


load_plugins()
