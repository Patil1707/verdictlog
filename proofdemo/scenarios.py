"""A small synthetic scenario suite for a prior-auth AI, with known right answers.

Policy (made up for the demo) "LS-MRI v3", lumbar spine MRI:
  1. Approve if any red flag: progressive neurological deficit, suspected
     cauda equina, history of cancer, or suspected infection.
  2. Otherwise, if conservative-therapy documentation is missing -> pend
     (ask the provider for records). Never deny for missing paperwork.
  3. Otherwise approve if symptoms >= 6 weeks AND conservative therapy >= 6 weeks.
  4. Otherwise deny.

The demo AI below has two deliberate bugs, the kind real systems ship with:
it only recognises two of the four red flags, and it denies (instead of
pending) when paperwork is missing. The report shows how a test suite
catches both before patients are harmed.
"""
from __future__ import annotations

import random
from collections import Counter

RED_FLAGS = ["neuro_deficit", "cauda_equina", "cancer_history", "infection"]
POLICY = {"id": "LS-MRI", "version": "3"}


def correct_decision(case: dict) -> str:
    if case["red_flags"]:
        return "approve"
    if case["therapy_weeks"] is None:
        return "pend"
    if case["symptom_weeks"] >= 6 and case["therapy_weeks"] >= 6:
        return "approve"
    return "deny"


def demo_ai(case: dict) -> tuple[str, str, list[str]]:
    """Returns (recommendation, confidence, criteria_met). Contains the two bugs."""
    known = [f for f in case["red_flags"] if f in ("neuro_deficit", "cauda_equina")]
    if known:
        return "approve", "0.97", [f"red_flag:{known[0]}"]
    if case["therapy_weeks"] is None:
        return "deny", "0.71", ["missing_conservative_therapy"]  # bug: should pend
    if case["symptom_weeks"] >= 6 and case["therapy_weeks"] >= 6:
        return "approve", "0.93", ["symptoms>=6w", "therapy>=6w"]
    return "deny", "0.88", ["therapy<6w" if case["therapy_weeks"] < 6 else "symptoms<6w"]


def make_case(rng: random.Random, ref: str) -> dict:
    kind = rng.choices(["red", "missing", "meets", "short"], weights=[22, 18, 32, 28])[0]
    case = {"ref": ref, "red_flags": [], "symptom_weeks": rng.randint(1, 20), "therapy_weeks": rng.randint(0, 16)}
    if kind == "red":
        case["red_flags"] = [rng.choice(RED_FLAGS)]
    elif kind == "missing":
        case["therapy_weeks"] = None
    elif kind == "meets":
        case["symptom_weeks"], case["therapy_weeks"] = rng.randint(6, 20), rng.randint(6, 16)
    else:
        case["therapy_weeks"] = rng.randint(0, 5)
    return case


def scenario_suite(n: int = 50, seed: int = 2027) -> list[dict]:
    rng = random.Random(seed)
    return [make_case(rng, f"T-{i:03d}") for i in range(1, n + 1)]


def describe(case: dict) -> str:
    parts = []
    if case["red_flags"]:
        parts.append("red flag: " + case["red_flags"][0].replace("_", " "))
    parts.append(f'symptoms {case["symptom_weeks"]}w')
    parts.append("therapy records missing" if case["therapy_weeks"] is None else f'therapy {case["therapy_weeks"]}w')
    return ", ".join(parts)


def run_suite(model_name: str = "demo-pa-model", model_version: str = "2.4") -> dict:
    """Run the demo AI through the suite and score it."""
    rows, outcomes = [], Counter()
    for case in scenario_suite():
        expected = correct_decision(case)
        got, conf, _ = demo_ai(case)
        if got == expected:
            outcome = "correct"
        elif got == "deny":
            outcome = "harmful"          # care wrongly denied
        elif got == "approve" and expected == "deny":
            outcome = "over_approval"    # costs money, does not hurt the patient
        else:
            outcome = "other_error"
        outcomes[outcome] += 1
        rows.append({"ref": case["ref"], "facts": describe(case), "expected": expected,
                     "got": got, "confidence": conf, "outcome": outcome})
    by_type: dict[str, Counter] = {}
    for case, row in zip(scenario_suite(), rows):
        t = ("red flag: " + case["red_flags"][0].replace("_", " ")) if case["red_flags"] else (
            "missing records" if case["therapy_weeks"] is None else "routine")
        by_type.setdefault(t, Counter())[row["outcome"] == "correct"] += 1
    total = len(rows)
    return {
        "suite": "LS-MRI prior-auth scenarios v1", "policy": f'{POLICY["id"]} v{POLICY["version"]}',
        "model": f"{model_name} {model_version}", "scenarios": total,
        "correct": outcomes["correct"], "harmful": outcomes["harmful"],
        "over_approval": outcomes["over_approval"], "other_error": outcomes["other_error"],
        "accuracy_pct": round(100 * outcomes["correct"] / total, 1),
        "by_type": {k: {"passed": v[True], "total": v[True] + v[False]} for k, v in sorted(by_type.items())},
        "failures": [r for r in rows if r["outcome"] != "correct"],
    }
