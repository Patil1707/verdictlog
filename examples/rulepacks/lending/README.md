# Verdictlog rule pack: consumer lending (community)

Example [rule pack](../../../docs/RULE_PACKS.md) for AI-assisted credit / loan decisions.

Rules (illustrative, not legal advice):

- adverse action without a human reviewer
- rubber-stamp reviews under 60 seconds
- final decision that never notifies the applicant
- AI denial finalized without recording adverse-action reason codes

## Install

```bash
# from this directory, with Verdictlog already installed
pip install -e .
verdictlog profiles   # should list us.lending.adverse_action.v1
```

## Use

```bash
verdictlog create-stream acme loan-decisions --profile us.lending.adverse_action.v1
```
