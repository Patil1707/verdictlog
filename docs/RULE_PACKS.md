# Writing a rule pack

A rule pack adds compliance profiles to Verdictlog without changing it. It's
an ordinary Python package that declares an entry point in the
`verdictlog.profiles` group. When it's installed next to Verdictlog, the
server, the reports and `verdictlog profiles` pick it up automatically.

## 1. Write the rules

Each rule is a function that gets one case (all events for one subject) and
returns `True` when the case breaks the rule.

```python
# my_rules/ca.py
from verdictlog.profiles import PA_CLINICAL, Profile, Rule, is_adverse


def denial_without_physician(case):
    return is_adverse(case) and not any(r["actor"].get("role") == "physician" for r in case["reviews"])


PROFILE = Profile(
    name="us.ca.example.2026.v1",
    description="Example pack: medical-necessity denials need a physician",
    version="2026.1",
    tier="commercial",  # or "community", or your own label
    outcomes={"approve", "deny", "partial", "pend"},
    human_roles=PA_CLINICAL | {"non_clinical"},
    rules=[
        Rule(
            "denial_without_physician",
            "Denial not reviewed by a physician",
            "high",
            denial_without_physician,
            reference="(the statute or policy section this enforces)",
        ),
    ],
)
```

A case looks like this:

| Key | Contents |
|---|---|
| `subject` | the case reference |
| `proposed` | the AI's `decision.proposed` event, or `None` |
| `reviews` | the `decision.reviewed` events, in order |
| `final` | the `decision.finalized` event, or `None` |
| `notified` | whether a `decision.notified` event exists |
| `events` | every record for the case, with `seq` and `received_at` |

## 2. Declare the entry point

```toml
# pyproject.toml of your package
[project]
name = "my-verdictlog-rules"
dependencies = ["verdictlog"]

[project.entry-points."verdictlog.profiles"]
ca = "my_rules.ca:PROFILE"
```

The entry point can point to a `Profile`, a list of profiles, or a function
returning either.

## 3. Install and use

```bash
pip install my-verdictlog-rules
verdictlog profiles                          # shows us.ca.example.2026.v1
verdictlog create-stream acme pa-ca --profile us.ca.example.2026.v1
```

## Rules for rule packs

- Names are unique. A pack can't replace a built-in profile or another
  pack's profile; a clash is logged and skipped.
- A pack that fails to load is logged and skipped. It never stops the server.
- Version your profiles in the name (`...2026.v1`) when the rules change
  meaning, so old streams keep the rules they were created with.
- Fill in `reference` for every rule. Reports show it next to each finding.
