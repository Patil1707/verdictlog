# Demo data

`ca_imr_sample.csv` is a sample of 120 real, de-identified cases (decided 2023 to 2025) from the
**Independent Medical Review (IMR) Determinations, Trend** dataset published by the California
Department of Managed Health Care (DMHC), licensed under Creative Commons Attribution (CC BY):
https://lab.data.ca.gov/dataset/independent-medical-review-imr-determinations-trend

Each row is a health-plan denial that a patient appealed to independent physician reviewers, with the
outcome (the plan's decision upheld or overturned). The sample keeps the real proportion of outcomes
for those years (67.5% overturned, from 7,691 cases) and only coarse fields: diagnosis and treatment
categories, case type, review type, outcome and days to review. It drops the free-text findings, age
and gender. It was made with `tools/make_imr_sample.py`; changes from the source: sampling and
column selection only.

In the demo's `ca-imr-cases` stream the **case types and appeal outcomes are real**. Everything
else (the AI recommendations, reviewer names and keys, review times, credential checks, and the
problems the report finds) is **synthetic**, added so the demo shows how Verdictlog works. Twelve
upheld denials, picked at random, carry one planted problem each (the rules look at denials, and an
overturned denial ends approved). In eight other cases the AI recommended approval and the clinician
denied anyway, so the demo also shows humans overruling the AI. No finding in the demo says anything about how a real health plan
handled a real case.

Source: California Department of Managed Health Care, Independent Medical Review (IMR)
Determinations, Trend, CC BY.
