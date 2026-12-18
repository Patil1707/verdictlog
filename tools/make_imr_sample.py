"""Build verdictlog/demo_data/ca_imr_sample.csv from the California DMHC
Independent Medical Review dataset (CC BY, California Department of Managed
Health Care): https://lab.data.ca.gov/dataset/independent-medical-review-imr-determinations-trend

    python tools/make_imr_sample.py independent-medical-review-imr-determinations-trends.csv

Keeps a seeded random sample of recent cases and only the coarse fields the
demo needs (no free-text findings, no age or gender).
"""

import csv
import random
import sys
from pathlib import Path

FIELDS = [
    "ReferenceID",
    "ReportYear",
    "DiagnosisCategory",
    "DiagnosisSubCategory",
    "TreatmentCategory",
    "TreatmentSubCategory",
    "Type",
    "IMRType",
    "Determination",
    "DaysToReview",
]
OUT = Path(__file__).resolve().parent.parent / "verdictlog" / "demo_data" / "ca_imr_sample.csv"


def main(src: str, n: int = 120, seed: int = 2026) -> None:
    with open(src, encoding="utf-8-sig", errors="replace", newline="") as f:
        rows = [
            r
            for r in csv.DictReader(f)
            if r["ReportYear"] in ("2023", "2024", "2025") and r["Determination"] and r["TreatmentCategory"]
        ]
    # Stratified by outcome, so the sample keeps the real overturned/upheld proportion.
    rng, sample = random.Random(seed), []
    groups = {}
    for r in rows:
        groups.setdefault(r["Determination"], []).append(r)
    for i, (_det, group) in enumerate(sorted(groups.items())):
        k = round(n * len(group) / len(rows)) if i < len(groups) - 1 else n - len(sample)
        sample += rng.sample(group, k)
    sample.sort(key=lambda r: r["ReferenceID"])
    with open(OUT, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        for r in sample:
            w.writerow({k: " ".join(r[k].split()) for k in FIELDS})
    print(f"wrote {len(sample)} of {len(rows)} cases to {OUT}")


if __name__ == "__main__":
    main(sys.argv[1])
