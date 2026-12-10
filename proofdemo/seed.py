"""Generate a month of synthetic, AI-assisted prior-auth decisions for the demo.

Nothing here is real patient data. A few problems are planted on purpose so
the compliance report has something to catch: denials with no human review,
a denial reviewed by a non-clinician, quick "rubber stamp" reviews and a
missing member notice.
"""
from __future__ import annotations

import random
from datetime import timedelta

from sqlalchemy.orm import Session

from app.crypto import Signer, canonical_json, sha256_hex
from app.util import utcnow

from .ledger import AIRecommendation, Determination, HumanReview, MemberNotice, append_event
from .scenarios import POLICY, correct_decision, demo_ai, make_case

REVIEWERS = [("dr-0142", "physician"), ("dr-0177", "physician"), ("rn-0310", "nurse"), ("dr-0201", "physician")]
PLANTED = {17: "auto_deny", 63: "auto_deny", 41: "non_clinical", 9: "rubber", 52: "rubber", 88: "rubber",
           104: "no_notice"}


def seed(session: Session, signer: Signer, stream: str, n_cases: int = 120, seed_value: int = 7) -> int:
    rng = random.Random(seed_value)
    t = utcnow() - timedelta(days=30)
    step = timedelta(days=30) / (n_cases * 4)
    count = 0

    def add(event, gap_factor=1.0):
        nonlocal t, count
        t += step * gap_factor * rng.uniform(0.5, 1.5)
        append_event(session, signer, stream, event, received_at=t)
        count += 1

    for i in range(1, n_cases + 1):
        ref = f"PA-{26000 + i}"
        case = make_case(rng, ref)
        version = "2.3" if i <= n_cases // 2 else "2.4"
        plant = PLANTED.get(i)
        if plant in ("auto_deny", "non_clinical", "rubber"):
            # make it a case the AI recommends denying, so the planted problem is visible
            case.update(red_flags=[], symptom_weeks=rng.randint(1, 20), therapy_weeks=rng.randint(0, 5))
        rec, conf, criteria = demo_ai(case)
        facts = {k: v for k, v in case.items() if k != "ref"}
        add(AIRecommendation(type="ai_recommendation", case=ref, model="demo-pa-model", model_version=version,
                             policy_id=POLICY["id"], policy_version=POLICY["version"], recommendation=rec,
                             confidence=conf, criteria_met=criteria,
                             inputs_sha256=sha256_hex(canonical_json(facts))))
        if rec == "approve" and plant in (None, "no_notice"):
            add(Determination(type="determination", case=ref, decision="approve", decided_by="auto",
                              reason_code="criteria_met"), 0.2)
        elif plant == "auto_deny":
            add(Determination(type="determination", case=ref, decision="deny", decided_by="auto",
                              reason_code="criteria_not_met"), 0.2)
        else:
            reviewer, role = rng.choice(REVIEWERS)
            if plant == "non_clinical":
                reviewer, role = "ops-0055", "non_clinical"
            right = correct_decision(case)
            decision = right if rng.random() < 0.85 else rec   # reviewers usually catch AI errors
            secs = rng.randint(180, 1100)
            if plant in ("rubber", "non_clinical"):
                decision, secs = "deny", rng.randint(18, 50)
            add(HumanReview(type="human_review", case=ref, reviewer_ref=reviewer, reviewer_role=role,
                            decision=decision, seconds_spent=secs,
                            notes_sha256=sha256_hex(f"{ref}-notes-{rng.random()}")), 2.0)
            add(Determination(type="determination", case=ref, decision=decision, decided_by="human",
                              reason_code="clinical_review"), 0.3)
        if plant != "no_notice":
            add(MemberNotice(type="member_notice", case=ref, channel=rng.choice(["mail", "portal", "portal"])), 0.5)
    session.commit()
    return count
