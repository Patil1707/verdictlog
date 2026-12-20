"""The `verdictlog` command.

    verdictlog demo                      # sample data + web console in one step
    verdictlog serve [--port 8030]       # run the ledger (settings from VL_* env vars)
    verdictlog witness --trust <hex>     # run an outside witness
    verdictlog verify --base URL --stream NAME --api-key KEY [--keys keys.json] [--witness URL]
    verdictlog pin-keys --base URL --out keys.json [--witness URL]    # pin a ledger's (or witness's) keys
    verdictlog verify-page --out verify.html                          # a verify page to open on your own computer
    verdictlog case show --stream S --subject CASE --base URL --api-key KEY
    verdictlog case export --stream S --subject CASE --out pack.json --base URL --api-key KEY
    verdictlog completeness --stream S --expected-file cases.txt --base URL --api-key KEY
    verdictlog mcp-proxy --stream S -- <upstream MCP server command>   # record every tool call
    verdictlog mcp-server --stream S                                   # tools to log decisions
    verdictlog reviewer keygen --out ph-101.key                        # a reviewer's own signing key
    verdictlog reviewer enroll --stream S --reviewer-id ph-101 --role physician --public-key HEX
    verdictlog reviewer verify-npi --stream S --reviewer-id ph-101 --npi 1234567893 --license-state CA
    verdictlog reviewer record-license --stream S --reviewer-id ph-101 --state CA --license A12345 \
        --status active --source ca-medical-board --license-expires 2028-06-30 --evidence-file board.pdf

Admin (org and key creation is deliberately not exposed over HTTP):
    verdictlog create-org acme "Acme Health"
    verdictlog create-key acme --scopes events:write records:read --label prod
    verdictlog create-stream acme prior-auth --profile us.prior_auth.v1
    verdictlog revoke-key <prefix>
    verdictlog checkpoint
    verdictlog rotate-signing-key [--org acme]
    verdictlog signing-keys              # every signing key and where it is held (file or KMS)
    verdictlog create-org-key acme       # give a customer its own signing key
    verdictlog org-keys acme --out acme-keys.json   # its public keys, for verify --org-keys
    verdictlog db upgrade | current      # database schema (Alembic); see VL_AUTO_MIGRATE
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Collection

from verdictlog import __version__

ALL_SCOPES = ["events:write", "records:read", "checkpoints:write", "streams:admin", "reviewers:admin"]


def _session(settings):
    from sqlalchemy.orm import sessionmaker

    from .db import make_engine
    from .migrate import LEDGER, ensure_schema

    engine = make_engine(settings.database_url)
    ensure_schema(engine, LEDGER, auto_upgrade=settings.auto_migrate)
    return sessionmaker(engine, expire_on_commit=False)()


def cmd_completeness(args) -> int:
    """Compare expected case IDs (or a count) against subjects on the ledger."""
    import json
    import os
    from pathlib import Path

    from .client import Verdictlog, VerdictlogError
    from .completeness import compare_subjects, format_completeness, subjects_from_records

    base = args.base or os.environ.get("VL_BASE_URL", "http://127.0.0.1:8030")
    api_key = args.api_key or os.environ.get("VL_API_KEY")
    if not api_key:
        print("set --api-key or VL_API_KEY", file=sys.stderr)
        return 2
    expected = None
    if args.expected_file:
        text = Path(args.expected_file).read_text(encoding="utf-8")
        try:
            data = json.loads(text)
            expected = data if isinstance(data, list) else data.get("subjects") or data.get("cases")
        except json.JSONDecodeError:
            expected = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]
        if expected is None:
            print("expected file must be a JSON list, {subjects:[...]}, or one id per line", file=sys.stderr)
            return 2
    if expected is None and args.expected_count is None:
        print("pass --expected-file or --expected-count", file=sys.stderr)
        return 2

    client = Verdictlog(api_key=api_key, base_url=base)
    try:
        records = client.records(args.stream)
    except VerdictlogError as e:
        print(f"{e.status}: {e.detail}", file=sys.stderr)
        return 2
    report = compare_subjects(
        subjects_from_records(records),
        expected,
        expected_count=args.expected_count,
        stream=args.stream,
    )
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_completeness(report), end="")
    missing = report.get("missing") or []
    shortfall = report.get("missing_count") or 0
    return 1 if missing or shortfall else 0


def cmd_case(args) -> int:
    """Show or export a portable evidence pack for one subject."""
    import os

    from .client import Verdictlog, VerdictlogError
    from .export import fetch_case_pack, format_case_text, write_case_pack

    base = args.base or os.environ.get("VL_BASE_URL", "http://127.0.0.1:8030")
    api_key = args.api_key or os.environ.get("VL_API_KEY")
    if not api_key:
        print("set --api-key or VL_API_KEY", file=sys.stderr)
        return 2
    client = Verdictlog(api_key=api_key, base_url=base)
    try:
        pack = fetch_case_pack(
            client, args.stream, args.subject, with_proofs=not args.no_proofs, profile_name=args.profile
        )
    except KeyError as e:
        print(str(e), file=sys.stderr)
        return 1
    except VerdictlogError as e:
        print(f"{e.status}: {e.detail}", file=sys.stderr)
        return 2

    if args.action == "show":
        print(format_case_text(pack), end="")
        return 0

    path = write_case_pack(pack, args.out, format=args.format)
    print(f"wrote {path}")
    return 0


def cmd_model_digest(args) -> int:
    """Print the digest to pass as model_digest (Recorder, integrations, --model-digest)."""
    from .weights import ollama_digest, weights_digest, weights_manifest

    try:
        if args.ollama:
            print(ollama_digest(args.ollama, args.ollama_url))
            return 0
        if args.manifest:
            for line in weights_manifest(args.path):
                print(line)
        print(weights_digest(args.path))
    except Exception as e:  # noqa: BLE001 - a missing path or Ollama not running: say so plainly
        print(f"model-digest: {e}", file=sys.stderr)
        return 1
    return 0


def cmd_db(args) -> int:
    import os

    from . import migrate as M
    from .config import Settings
    from .db import make_engine

    target = M.TARGETS[args.target]
    if args.action == "app-grants":
        from .guard import app_grants_sql

        print(app_grants_sql(args.role), end="")
        return 0
    url = args.database_url or (
        Settings.from_env().database_url
        if args.target == "ledger"
        else os.environ.get("VLW_DATABASE_URL", "sqlite:///./witness-data/witness.db")
    )
    engine = make_engine(url)
    if args.action == "current":
        print(f"{target.name}: at {M.current(engine, target) or 'no revision'} (latest {M.head(target)})")
        if target is M.LEDGER:
            from .guard import is_installed

            g = is_installed(engine)
            print(
                "append-only guard: "
                + {
                    True: "installed",
                    False: "MISSING (run `verdictlog db upgrade`)",
                    None: "not available for this database",
                }[g]
            )
        return 0
    if args.action == "upgrade":
        print(
            f"{target.name}: {M.ensure_schema(engine, target, auto_upgrade=True)}, now at {M.current(engine, target)}"
        )
        return 0
    M.revision(engine, target, args.message, autogenerate=True)  # contributors only
    return 0


def _demo_npi(base: int) -> str:
    """A synthetic, check-digit-valid NPI (not a real provider)."""
    from .reviewers import npi_is_valid

    stem = f"1{base:08d}"
    return next(stem + str(d) for d in range(10) if npi_is_valid(stem + str(d)))


def _demo_t0():
    """Demo times are relative to now (about a day ago), so nothing looks backdated or in the future."""
    from datetime import datetime, timedelta, timezone

    return (datetime.now(timezone.utc) - timedelta(hours=26)).replace(second=0, microsecond=0)


def _demo_reviewers(
    people: dict, t0, fp, passkey_ids=(), failed_npi=(), npi_base=2026_0000
) -> tuple[list, dict]:
    """Enrol `people` ({id: role}) with their own signing keys, plus a CA licence check and an NPI check
    for each clinician (synthetic registry and board answers). Returns (events, keys)."""
    from datetime import timedelta

    from .reviewers import (
        ReviewerKey,
        SoftwarePasskey,
        credential_event,
        enrollment_event,
        license_check_event,
    )

    ts = lambda minutes: (t0 + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
    keys = {rid: SoftwarePasskey() if rid in passkey_ids else ReviewerKey.generate() for rid in people}
    ev = []
    for n, (rid, role) in enumerate(people.items()):
        npi = _demo_npi(npi_base + n)
        key = keys[rid]
        if isinstance(key, SoftwarePasskey):
            enr = key.enrollment_event(rid, role, npi=npi)
            enr["occurred_at"] = ts(-3000)
        else:
            enr = enrollment_event(rid, key.public_hex, role, npi=npi, occurred_at=ts(-3000))
        ev.append(enr)
        if role != "non_clinical":
            ev.append(
                license_check_event(
                    rid,
                    "CA",
                    f"A{n}0912",
                    "active",
                    source="demo-state-board",
                    license_expires="2028-06-30",
                    evidence_sha256=fp.digest(f"board-{rid}"),
                    checked_at=t0 - timedelta(days=3),
                )
            )
            bad = rid in failed_npi
            lookup = {
                "found": True,
                "enumeration_type": "NPI-1",
                "status": "D" if bad else "A",
                "response_sha256": fp.digest(f"registry-{rid}"),
                "taxonomies": [
                    {"code": "207R00000X", "primary": True, "state": "CA", "license": f"A{n}0912"}
                ],
            }
            ev.append(
                credential_event(
                    rid,
                    npi,
                    lookup,
                    license_state="CA",
                    source="demo-registry",
                    checked_at=t0 - timedelta(days=2),
                )
            )
    return ev, keys


def _demo_events(org: str = "demo", stream: str = "prior-auth") -> list[dict]:
    """A small, synthetic prior-auth story with a few problems to find.

    Reviewers are enrolled with their own signing keys (ph-102 with a passkey,
    the rest with Ed25519 keys), NPI-checked against a synthetic registry
    answer (not the real NPPES) and licence-checked in CA (synthetic board
    records). Planted problems: no clinician (case-1007), reviewer not licensed
    in the case's state (case-1008, NV), non-clinical reviewer (case-1010),
    short reviews (case-1014, case-1020), unsigned review (case-1016),
    reviewer with a failed NPI check (case-1017), no evidence opened before
    deciding (case-1020), member not notified (case-1022).
    """
    from datetime import timedelta

    from .client import Fingerprinter
    from .reviewers import evidence_viewed_event

    t0 = _demo_t0()
    ts = lambda minutes: (t0 + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
    fp = Fingerprinter("demo-only-fingerprint-secret-not-for-real-use")
    people = {
        "ph-101": "physician",
        "ph-102": "physician",
        "ph-103": "nurse",
        "ph-104": "physician",
        "nc-201": "non_clinical",
    }
    # ph-102 signs with a passkey (a software stand-in for Face ID / a security key); the rest with Ed25519 keys.
    ev, keys = _demo_reviewers(people, t0, fp, passkey_ids=("ph-102",), failed_npi=("ph-104",))

    def ai(s, out, v, at):
        return {
            "type": "decision.proposed",
            "subject": s,
            "outcome": out,
            "confidence": "0.86",
            "occurred_at": ts(at),
            "attrs": {"jurisdiction": "NV" if s == "case-1008" else "CA"},
            "actor": {"type": "ai", "id": "pa-agent", "model": "pa-model", "model_version": v},
            "policy": {"id": "LS-MRI", "version": "3"},
            "reasons": ["therapy<6w"] if out == "deny" else [],
            "evidence": {"clinical_inputs": fp.digest(f"chart-{s}")},
        }

    def viewed(s, rid, at, ms):
        return evidence_viewed_event(
            s,
            rid,
            people[rid],
            {"clinical_notes": fp.digest(f"notes-{s}"), "imaging_request": fp.digest(f"order-{s}")},
            duration_ms=ms,
            occurred_at=ts(at),
        )

    def rv(s, out, ms, rid, at, sign=True):
        e = {
            "type": "decision.reviewed",
            "subject": s,
            "outcome": out,
            "duration_ms": ms,
            "occurred_at": ts(at),
            "actor": {"type": "human", "id": rid, "role": people[rid]},
        }
        return keys[rid].sign(e, org, stream) if sign else e

    def fin(s, out, at, human=True):
        actor = (
            {"type": "human", "id": "dr-201", "role": "physician"}
            if human
            else {"type": "system", "id": "rules-engine"}
        )
        return {
            "type": "decision.finalized",
            "subject": s,
            "outcome": out,
            "actor": actor,
            "occurred_at": ts(at),
        }

    def note(s, at):
        return {
            "type": "decision.notified",
            "subject": s,
            "actor": {"type": "system", "id": "mailer"},
            "occurred_at": ts(at),
        }

    reviewers = ["ph-101", "ph-102", "ph-103"]
    for i in range(1, 25):
        s = f"case-{1000 + i}"
        v = "2.3" if i < 12 else "2.4"
        m = i * 60
        rid = reviewers[i % 3]
        if i % 3 == 0:
            ev += [ai(s, "approve", v, m), fin(s, "approve", m + 1, human=False), note(s, m + 2)]
        elif i == 7:
            ev += [ai(s, "deny", v, m), fin(s, "deny", m + 1, human=False), note(s, m + 2)]  # no clinician
        elif i == 10:
            ev += [
                ai(s, "deny", v, m),
                viewed(s, "nc-201", m + 1, 20_000),
                rv(s, "deny", 25_000, "nc-201", m + 2),
                fin(s, "deny", m + 3),
                note(s, m + 4),
            ]  # non-clinical
        elif i == 14:
            ev += [
                ai(s, "deny", v, m),
                viewed(s, rid, m + 1, 9_000),
                rv(s, "deny", 18_000, rid, m + 2),
                fin(s, "deny", m + 3),
                note(s, m + 4),
            ]  # short review
        elif i == 16:
            ev += [
                ai(s, "deny", v, m),
                viewed(s, rid, m + 1, 200_000),
                rv(s, "deny", 400_000, rid, m + 8, sign=False),
                fin(s, "deny", m + 9),
                note(s, m + 10),
            ]  # unsigned
        elif i == 17:
            ev += [
                ai(s, "deny", v, m),
                viewed(s, "ph-104", m + 1, 200_000),
                rv(s, "deny", 420_000, "ph-104", m + 8),
                fin(s, "deny", m + 9),
                note(s, m + 10),
            ]  # failed credential
        elif i == 20:
            ev += [
                ai(s, "deny", v, m),
                rv(s, "deny", 18_000, rid, m + 1),
                fin(s, "deny", m + 2),
                note(s, m + 3),
            ]  # opened nothing
        elif i == 22:
            ev += [
                ai(s, "deny", v, m),
                viewed(s, rid, m + 1, 300_000),
                rv(s, "approve", 540_000, rid, m + 10),
                fin(s, "approve", m + 11),
            ]  # not notified
        else:
            out = "approve" if i % 2 else "deny"
            ms = 300_000 + i * 9_000
            ev += [
                ai(s, "deny", v, m),
                viewed(s, rid, m + 1, ms // 2),
                rv(s, out, ms, rid, m + 7),
                fin(s, out, m + 8),
                note(s, m + 9),
            ]
    return ev


def _imr_demo_events(org: str = "demo", stream: str = "ca-imr-cases") -> list[dict]:
    """Real case types and appeal outcomes, synthetic everything else (see demo_data/README.md).

    Each row of demo_data/ca_imr_sample.csv is a real California health-plan denial that went to
    Independent Medical Review. The demo replays it as: AI recommends denial, a clinician opens the
    evidence and signs the denial, the plan finalizes and notifies the member, then the independent
    review's real outcome is recorded (action.executed by the state program), and an overturned denial
    becomes an approval. Twelve upheld denials (picked at random) get one synthetic problem each: short
    review, unsigned, no evidence opened, no clinician, member not notified, review time missing. Only
    upheld denials get them because the rules look at denials, and an overturned one ends approved.
    In eight other cases (four later overturned, four upheld) the AI recommended approval and the
    clinician denied anyway: every one of these cases was a real denial, so a human overrode the AI and
    owns the decision."""
    import csv
    import random
    from datetime import timedelta
    from importlib.resources import files

    from .client import Fingerprinter
    from .reviewers import evidence_viewed_event

    t0 = _demo_t0() - timedelta(hours=14)  # spread over the last ~40 hours
    ts = lambda minutes: (t0 + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
    fp = Fingerprinter("demo-only-fingerprint-secret-not-for-real-use")
    people = {"ph-301": "physician", "ph-302": "physician", "ph-303": "pharmacist", "ph-304": "physician"}
    ev, keys = _demo_reviewers(people, t0, fp, npi_base=2026_0300)
    rows = list(
        csv.DictReader(
            files("verdictlog.demo_data")
            .joinpath("ca_imr_sample.csv")
            .read_text(encoding="utf-8")
            .splitlines()
        )
    )
    # A fixed seed keeps the demo sample the same on every run; nothing here is a secret.
    rng = random.Random(1120)  # noqa: S311  # nosec B311
    clip = lambda v: v[:200]
    upheld = [i for i, r in enumerate(rows) if not r["Determination"].startswith("Overturned")]
    kinds = ["no_clinician", "short", "unsigned", "blind", "not_notified", "no_time"] * 2
    planted = dict(zip(rng.sample(upheld, min(len(kinds), len(upheld))), kinds, strict=False))
    clean = [i for i in range(len(rows)) if i not in planted]
    over = [i for i in clean if rows[i]["Determination"].startswith("Overturned")]
    overruled = set(rng.sample(over, 4)) | set(rng.sample([i for i in clean if i not in over], 4))
    for i, r in enumerate(rows):
        s, m = f"imr-{r['ReferenceID']}", i * 18
        rid = "ph-303" if r["TreatmentCategory"] == "Pharmacy" else ("ph-301", "ph-302", "ph-304")[i % 3]
        problem = planted.get(i)
        overturned = r["Determination"].startswith("Overturned")
        ai_approves = i in overruled
        ev.append(
            {
                "type": "decision.proposed",
                "subject": s,
                "outcome": "approve" if ai_approves else "deny",
                "occurred_at": ts(m),
                "confidence": f"0.{rng.randint(55, 75) if ai_approves else rng.randint(70, 97)}",
                "reasons": ["meets coverage criteria"] if ai_approves else [clip(r["Type"])[:80]],
                "actor": {"type": "ai", "id": "pa-agent", "model": "pa-model", "model_version": "2.4"},
                "policy": {
                    "id": "UM-" + r["TreatmentCategory"].upper().replace(" ", "-").replace("&", "AND")[:30],
                    "version": "1",
                },
                "evidence": {"clinical_inputs": fp.digest(f"chart-{s}")},
                "attrs": {
                    "jurisdiction": "CA",
                    "diagnosis": clip(r["DiagnosisCategory"]),
                    "diagnosis_detail": clip(r["DiagnosisSubCategory"]),
                    "treatment": clip(r["TreatmentCategory"]),
                    "treatment_detail": clip(r["TreatmentSubCategory"]),
                    "case_type": clip(r["Type"]),
                    "review_type": clip(r["IMRType"]),
                    "source": "ca-dmhc-imr",
                    "source_ref": r["ReferenceID"],
                    "report_year": r["ReportYear"],
                },
            }
        )
        if problem == "no_clinician":
            ev.append(
                {
                    "type": "decision.finalized",
                    "subject": s,
                    "outcome": "deny",
                    "occurred_at": ts(m + 1),
                    "actor": {"type": "system", "id": "rules-engine"},
                }
            )
        else:
            ms = (
                None
                if problem == "no_time"
                else rng.randint(20, 55) * 1000
                if problem == "short"
                else rng.randint(4, 15) * 60_000
            )
            if problem != "blind":
                ev.append(
                    evidence_viewed_event(
                        s,
                        rid,
                        people[rid],
                        {"clinical_notes": fp.digest(f"notes-{s}")},
                        duration_ms=(ms or 240_000) // 2,
                        occurred_at=ts(m + 1),
                    )
                )
            review = {
                "type": "decision.reviewed",
                "subject": s,
                "outcome": "deny",
                "occurred_at": ts(m + 3),
                "actor": {"type": "human", "id": rid, "role": people[rid]},
            }
            if ms is not None:
                review["duration_ms"] = ms
            ev.append(review if problem == "unsigned" else keys[rid].sign(review, org, stream))
            ev.append(
                {
                    "type": "decision.finalized",
                    "subject": s,
                    "outcome": "deny",
                    "occurred_at": ts(m + 4),
                    "actor": {"type": "human", "id": rid, "role": people[rid]},
                }
            )
        if problem != "not_notified":
            ev.append(
                {
                    "type": "decision.notified",
                    "subject": s,
                    "occurred_at": ts(m + 5),
                    "actor": {"type": "system", "id": "mailer"},
                }
            )
        ev.append(
            {
                "type": "action.executed",
                "subject": s,
                "outcome": "overturned" if overturned else "upheld",
                "occurred_at": ts(m + 12),
                "actor": {"type": "system", "id": "ca-dmhc-imr"},
                "attrs": {
                    "stage": "independent_medical_review",
                    "source": "ca-dmhc-imr",
                    "imr_days_to_review": r["DaysToReview"] or "unknown",
                },
            }
        )
        if overturned:
            ev.append(
                {
                    "type": "decision.finalized",
                    "subject": s,
                    "outcome": "approve",
                    "occurred_at": ts(m + 13),
                    "actor": {"type": "system", "id": "plan-um"},
                    "attrs": {"after": "imr_overturned"},
                }
            )
            ev.append(
                {
                    "type": "decision.notified",
                    "subject": s,
                    "occurred_at": ts(m + 14),
                    "actor": {"type": "system", "id": "mailer"},
                }
            )
    return ev


def cmd_demo(args) -> int:
    from sqlalchemy import select

    from . import service
    from .config import Settings
    from .keys import KeyRing
    from .models import Org

    port = args.port if args.no_serve else _free_port(args.port)
    wport = None if (args.no_witness or args.no_serve) else _free_port(port + 1, avoid={port})
    witness_url = f"http://localhost:{wport}" if wport else None
    witness_keys = KeyRing(f"{args.dir}/witness-keys") if wport else None
    settings = Settings(
        database_url=f"sqlite:///{args.dir}/demo.db",
        keys_dir=f"{args.dir}/keys",
        checkpoint_interval_seconds=15,
        checkpoint_delay_seconds=1.0,
        self_check_interval_seconds=20,
        log_origin="verdictlog-demo",
        cors_origins=("*",),  # lets the standalone verify page, opened from a file, read the demo
        witness_urls=(witness_url,) if witness_url else (),
        witness_keys=tuple(k["public_key"] for k in witness_keys.public_keys()) if witness_keys else (),
    )
    keys = KeyRing(settings.keys_dir)
    s = _session(settings)
    org = s.scalars(select(Org).where(Org.slug == "demo")).first()
    if not org:
        org = service.create_org(s, "demo", "Demo Health Plan")
        service.create_stream(s, org, "prior-auth", "us.prior_auth.v2")
        service.create_stream(s, org, "ca-imr-cases", "us.prior_auth.v2")
        s.commit()
        service.append(s, keys, org, "prior-auth", _demo_events("demo", "prior-auth"))
        service.append(s, keys, org, "ca-imr-cases", _imr_demo_events("demo", "ca-imr-cases"))
        for name in ("prior-auth", "ca-imr-cases"):
            service.create_checkpoint(s, keys, org, service.get_stream(s, org, name), settings.log_origin)
    token = service.create_api_key(s, org, ALL_SCOPES, label="demo")
    s.commit()
    s.close()
    url = f"http://localhost:{port}"
    signin = f"{url}/console/#key={token}"
    if port != args.port:
        print(f"\nPort {args.port} is busy, using {port}.", flush=True)
    print("\nVerdictlog demo is ready.", flush=True)
    print("  prior-auth:    a synthetic story with planted problems")
    print(
        "  ca-imr-cases:  120 real California appeal cases (DMHC, CC BY) with synthetic reviews\n", flush=True
    )
    print(f"  Console:  {signin}")
    print(f"  API key:  {token}")
    print(f"  API docs: {url}/docs")
    if witness_url:
        print(f"  Witness:  {witness_url}  (an outside witness, run locally for the demo)")
    print("  Self-check: every 20 s the server re-verifies every log and prints an alarm here if one breaks")
    print(f"\nThe console link signs you in. Data lives in {args.dir}", flush=True)
    print("\nCheck a log yourself from another terminal:", flush=True)
    wflag = f" --witness {witness_url} --min-cosignatures 1" if witness_url else ""
    print(f"  verdictlog verify --base {url} --stream ca-imr-cases --api-key {token}{wflag}", flush=True)
    print("Or check it the way an auditor would, from a page on your own computer:", flush=True)
    print(
        "  verdictlog verify-page --out verify.html      (then open verify.html in a browser)\n", flush=True
    )
    if args.no_serve:
        return 0
    import threading
    import time
    import webbrowser

    import uvicorn

    from .api import create_app

    if wport:
        from .witness import create_witness_app

        wapp = create_witness_app(
            f"sqlite:///{args.dir}/witness.db",
            f"{args.dir}/witness-keys",
            [k["public_key"] for k in keys.public_keys()],
        )
        wserver = uvicorn.Server(uvicorn.Config(wapp, host="127.0.0.1", port=wport, log_level="warning"))
        threading.Thread(target=wserver.run, daemon=True).start()
        for _ in range(200):  # wait up to 10 s for the witness to listen
            if wserver.started:
                break
            time.sleep(0.05)
    if not args.no_browser:
        threading.Timer(1.5, lambda: webbrowser.open(signin)).start()
    print("Press Ctrl+C to stop.", flush=True)
    uvicorn.run(create_app(settings), host="127.0.0.1", port=port, log_level="warning")
    return 0


def _free_port(start: int, avoid: Collection[int] = frozenset(), tries: int = 50) -> int:
    """The first port from start that nothing on this machine is listening on."""
    import socket

    for port in range(start, start + tries):
        if port in avoid:
            continue
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            if sock.connect_ex(("127.0.0.1", port)) == 0:  # something answers: in use
                continue
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            try:
                sock.bind(("127.0.0.1", port))
            except OSError:
                continue
        return port
    raise SystemExit(f"no free port between {start} and {start + tries - 1}; pass --port")


def _client_from_env():
    import os

    from .client import Verdictlog

    key = os.environ.get("VL_API_KEY")
    if not key:
        raise SystemExit(
            "set VL_API_KEY to a Verdictlog API key (and VL_BASE_URL if not http://127.0.0.1:8030)"
        )
    return Verdictlog(api_key=key, base_url=os.environ.get("VL_BASE_URL", "http://127.0.0.1:8030"))


def cmd_reviewer(args) -> int:
    import json

    from . import reviewers as R

    if args.action == "keygen":
        import os

        if os.path.exists(args.out):
            raise SystemExit(f"{args.out} already exists; refusing to overwrite a key")
        k = R.ReviewerKey.generate()
        fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"alg": "ed25519", "private_key": k.private_hex, "public_key": k.public_hex}, f)
        print(f"Private key written to {args.out}. Keep it on the reviewer's device only.")
        print(f"Public key (enroll this): {k.public_hex}")
        return 0
    if args.action == "enroll":
        ev = R.enrollment_event(args.reviewer_id, args.public_key, args.role, npi=args.npi)
        rec = _client_from_env().log(args.stream, ev)
        print(f"Enrolled {args.reviewer_id} at record {rec['entry']['seq']}")
        return 0
    if args.action == "record-license":
        evidence = None
        if args.evidence_file:
            import hashlib

            with open(args.evidence_file, "rb") as f:
                evidence = hashlib.sha256(f.read()).hexdigest()
        try:
            ev = R.license_check_event(
                args.reviewer_id,
                args.state,
                args.license,
                args.status,
                args.source,
                license_expires=args.license_expires,
                valid_days=args.valid_days,
                evidence_sha256=evidence,
            )
        except ValueError as e:
            raise SystemExit(f"error: {e}") from e
        print(
            f"Licence {ev['attrs']['license_state']} {args.license}: {ev['outcome'].upper()}"
            + (f"  ({', '.join(ev['reasons'])})" if ev["reasons"] else "")
            + f"; counts as current until {ev['attrs']['expires_at']}"
        )
        if args.dry_run:
            print(json.dumps(ev, indent=2))
            return 0 if ev["outcome"] == "verified" else 2
        rec = _client_from_env().log(args.stream, ev)
        print(f"Recorded licence check at record {rec['entry']['seq']}")
        return 0 if ev["outcome"] == "verified" else 2
    # verify-npi
    lookup = R.lookup_npi(args.npi)
    ev = R.credential_event(
        args.reviewer_id, args.npi, lookup, license_state=args.license_state, valid_days=args.valid_days
    )
    print(
        f"NPI {args.npi}: {ev['outcome'].upper()}"
        + (f"  ({', '.join(ev['reasons'])})" if ev["reasons"] else "")
    )
    for t in lookup.get("taxonomies", []):
        print(
            f"    taxonomy {t['code']} {t.get('desc') or ''}  state={t.get('state')}  license_listed={bool(t.get('license'))}"
            + ("  (primary)" if t.get("primary") else "")
        )
    if args.dry_run:
        print(json.dumps(ev, indent=2))
        return 0 if ev["outcome"] == "verified" else 2
    rec = _client_from_env().log(args.stream, ev)
    print(f"Recorded credential check at record {rec['entry']['seq']}")
    return 0 if ev["outcome"] == "verified" else 2


def cmd_serve(args) -> int:
    import uvicorn

    from .api import create_app
    from .config import Settings

    uvicorn.run(create_app(Settings.from_env()), host=args.host, port=args.port, proxy_headers=True)
    return 0


def _fetch_log_keys(url: str, attempts: int = 30) -> list[str]:
    """Trust on first use: read the ledger's public keys from its /v1/keys endpoint.

    Convenient for local trials (docker compose). For a real deployment pass the
    key with --trust after checking it out of band, so the witness never trusts
    whatever a network answer says.
    """
    import time

    import httpx

    for _ in range(attempts):
        try:
            keys = [
                k["public_key"] for k in httpx.get(url.rstrip("/") + "/v1/keys", timeout=5).json()["keys"]
            ]
            print(
                f"witness: trusting {len(keys)} key(s) from {url} (trust on first use)",
                file=sys.stderr,
                flush=True,
            )
            return keys
        except (httpx.HTTPError, ValueError, KeyError):
            time.sleep(2)
    raise SystemExit(f"could not read keys from {url}")


def _split_env(name: str) -> tuple:
    import os

    return tuple(x.strip() for x in os.environ.get(name, "").split(",") if x.strip())


def _read_trust_file(path: str) -> list[str]:
    """Log public keys (hex), one per line; text after # is a comment (e.g. who the log belongs to)."""
    import re

    keys = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            k = line.split("#", 1)[0].strip().lower()
            if not k:
                continue
            if not re.fullmatch(r"[0-9a-f]{64}", k):
                raise SystemExit(f"{path}:{n}: not an Ed25519 public key (64 hex characters)")
            keys.append(k)
    return keys


def cmd_witness(args) -> int:
    import uvicorn

    from .witness import create_witness_app

    trusted = list(args.trust or [])
    if args.trust_file:
        trusted += _read_trust_file(args.trust_file)
    if args.trust_url:
        trusted += _fetch_log_keys(args.trust_url)
    if not trusted:
        raise SystemExit("give --trust <public key hex>, --trust-file <file> or --trust-url <ledger URL>")
    app = create_witness_app(
        args.database_url, args.keys_dir, trusted, signing_keys=_split_env("VLW_SIGNING_KEYS")
    )
    uvicorn.run(app, host=args.host, port=args.port)
    return 0


def cmd_admin(args) -> int:
    import json

    from sqlalchemy import select

    from . import service
    from .config import Settings
    from .keys import KeyStore
    from .models import Org, Stream

    settings = Settings.from_env()
    store = KeyStore(settings.keys_dir, settings.signing_keys, dict(settings.org_signing_keys))
    keys = store.log
    if args.cmd == "signing-keys":
        rings = [("log", keys)] + [(f"org {o}", store.for_org(o)) for o in store.org_slugs()]
        for owner, ring in rings:
            for k in ring.describe():
                print(f"{k['key_id']}  {'active ' if k['active'] else 'retired'}  {owner:<12} {k['source']}")
        return 0
    if args.cmd == "org-keys":
        own = store.org_ring(args.org)
        if not own:
            sys.exit(f"org '{args.org}' has no signing keys of its own (create them with create-org-key)")
        pins = {k["key_id"]: k["public_key"] for k in own.public_keys()}
        text = json.dumps(pins, indent=2) + "\n"
        if args.out:
            with open(args.out, "w", encoding="utf-8") as f:
                f.write(text)
            print(f"wrote {len(pins)} key(s) of org {args.org} to {args.out}; give it to the customer to pin")
        else:
            print(text, end="")
        return 0
    with _session(settings) as s:

        def org_by_slug(slug):
            org = s.scalars(select(Org).where(Org.slug == slug)).first()
            if not org:
                sys.exit(f"no org '{slug}'")
            return org

        if args.cmd == "create-org":
            org = service.create_org(s, args.slug, args.name)
            s.commit()
            print(f"created org {org.slug}")
        elif args.cmd == "create-key":
            token = service.create_api_key(s, org_by_slug(args.org), args.scopes, args.label)
            s.commit()
            print("API key (shown once, store it securely):")
            print(token)
        elif args.cmd == "revoke-key":
            ok = service.revoke_api_key(s, args.prefix)
            s.commit()
            print("revoked" if ok else "no such key")
        elif args.cmd == "create-stream":
            st = service.create_stream(s, org_by_slug(args.org), args.name, args.profile)
            s.commit()
            print(f"created stream {st.name} ({st.profile})")
        elif args.cmd == "checkpoint":
            for st in s.scalars(select(Stream)).all():
                cp = service.create_checkpoint(s, keys, s.get(Org, st.org_id), st, settings.log_origin)
                print(f"{st.name}: " + (f"checkpoint at size {cp.tree_size}" if cp else "nothing new"))
        elif args.cmd == "create-org-key":
            org_by_slug(args.org)
            try:
                ring = store.create_org_ring(args.org)
            except ValueError as e:
                sys.exit(str(e))
            print(
                f"org {args.org} now has its own signing key {ring.active.key_id}; restart servers to use it. "
                f"Give the customer `verdictlog org-keys {args.org}` to pin."
            )
        elif args.cmd == "rotate-signing-key":
            ring = keys
            if args.org:
                ring = store.org_ring(args.org) or sys.exit(
                    f"org '{args.org}' has no signing keys of its own"
                )
            try:
                print(f"new active signing key {ring.rotate()}; restart servers to pick it up")
            except ValueError as e:
                sys.exit(str(e))
    return 0


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["verify"]:
        from .verifier import main as verify_main

        return verify_main(argv[1:])
    if argv[:1] == ["verify-receipts"]:
        from .verifier import main_receipts

        return main_receipts(argv[1:])
    if argv[:1] == ["pin-keys"]:
        from .verifier import main_pin

        return main_pin(argv[1:])
    if argv[:1] == ["verify-page"]:
        from .verifypage import main as page_main

        return page_main(argv[1:])

    p = argparse.ArgumentParser(prog="verdictlog", description="Tamper-evident records of AI decisions.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("demo", help="set up sample data and open the web console")
    a.add_argument("--port", type=int, default=8030)
    a.add_argument("--dir", default="./verdictlog-demo")
    a.add_argument("--no-serve", action="store_true")
    a.add_argument("--no-browser", action="store_true", help="don't open the console in a browser")
    a.add_argument("--no-witness", action="store_true", help="don't run a local outside witness")
    a = sub.add_parser("serve", help="run the ledger server")
    a.add_argument("--host", default="127.0.0.1")
    a.add_argument("--port", type=int, default=8030)
    a = sub.add_parser("witness", help="run an outside witness")
    a.add_argument("--trust", nargs="+", help="log public key(s), hex")
    a.add_argument("--trust-file", help="file of log public keys (hex), one per line, # comments")
    a.add_argument(
        "--trust-url", help="read the log's keys from this ledger URL on start (local trials only)"
    )
    a.add_argument("--host", default="127.0.0.1")
    a.add_argument("--port", type=int, default=8040)
    a.add_argument("--database-url", default="sqlite:///./witness-data/witness.db")
    a.add_argument("--keys-dir", default="./witness-data/keys")
    sub.add_parser("verify", help="verify a stream independently (see verdictlog verify -h)")
    sub.add_parser("verify-receipts", help="check the log still holds every record the ledger signed for you")
    sub.add_parser("pin-keys", help="save a ledger's or witness's public keys for later checks")
    sub.add_parser("verify-page", help="write a standalone verify page to open on your own computer")
    a = sub.add_parser("completeness", help="compare expected case IDs against subjects on the ledger")
    a.add_argument("--stream", required=True)
    a.add_argument("--base", help="ledger URL (default: VL_BASE_URL or http://127.0.0.1:8030)")
    a.add_argument("--api-key", help="API key (default: VL_API_KEY)")
    a.add_argument("--expected-file", help="JSON list / {subjects:[...]} / one subject id per line")
    a.add_argument("--expected-count", type=int, help="when you only know how many cases should exist")
    a.add_argument("--json", action="store_true", help="print the report as JSON")
    a = sub.add_parser("case", help="show or export an evidence pack for one case (subject)")
    csub = a.add_subparsers(dest="action", required=True)
    for action, help_ in (
        ("show", "print a case timeline and findings"),
        ("export", "write a portable JSON or folder evidence pack"),
    ):
        c = csub.add_parser(action, help=help_)
        c.add_argument("--stream", required=True)
        c.add_argument("--subject", required=True, help="pseudonymous case reference")
        c.add_argument("--base", help="ledger URL (default: VL_BASE_URL or http://127.0.0.1:8030)")
        c.add_argument("--api-key", help="API key (default: VL_API_KEY)")
        c.add_argument("--profile", help="override profile used for findings (default: stream's profile)")
        c.add_argument("--no-proofs", action="store_true", help="skip Merkle inclusion proofs")
        if action == "export":
            c.add_argument("--out", required=True, help="output .json file or directory")
            c.add_argument(
                "--format",
                choices=["json", "dir", "fhir"],
                default="json",
                help="json (default), dir (folder of files), or fhir (R4 AuditEvent Bundle)",
            )
    for name, help_ in (
        ("mcp-proxy", "record every tool call an agent makes through an MCP server"),
        ("mcp-server", "MCP tools that let an agent log its decisions and check the record"),
    ):
        a = sub.add_parser(name, help=help_)
        a.add_argument("--stream", required=True)
        a.add_argument("--agent-id", default="mcp-agent")
        a.add_argument("--model", help="model name of the agent, if known")
        a.add_argument("--model-version")
        a.add_argument(
            "--model-digest", help="sha256:... of the model's weights (see `verdictlog model-digest`)"
        )
        if name == "mcp-proxy":
            a.add_argument("--subject", help="case or session reference (default: a new id per run)")
            a.add_argument(
                "--server-name", help="name of the upstream server in the records (default: its command)"
            )
            a.add_argument(
                "--fail-closed", action="store_true", help="refuse a tool call if it cannot be recorded"
            )
            a.add_argument("command", nargs=argparse.REMAINDER, help="-- then the upstream server command")
    a = sub.add_parser("model-digest", help="SHA-256 digest of a model's weights, for actor.model_digest")
    a.add_argument("path", nargs="?", help="a model file (e.g. .gguf, .safetensors) or folder")
    a.add_argument("--ollama", metavar="MODEL", help="a model pulled into Ollama instead of a path")
    a.add_argument("--ollama-url", default="http://localhost:11434")
    a.add_argument("--manifest", action="store_true", help="also print each file's SHA-256 (folders)")
    a = sub.add_parser(
        "db", help="database schema: upgrade, show the current revision, or write a new migration"
    )
    a.add_argument("action", choices=["upgrade", "current", "revision", "app-grants"])
    a.add_argument("--role", default="verdictlog_app", help="for `app-grants`: the server's database role")
    a.add_argument("--target", choices=["ledger", "witness"], default="ledger")
    a.add_argument("--database-url", help="default: VL_DATABASE_URL (ledger) or VLW_DATABASE_URL (witness)")
    a.add_argument("-m", "--message", default="schema change", help="for `revision`")
    a = sub.add_parser(
        "reviewer", help="reviewer keys, enrolment and credential checks (proof of clinical review)"
    )
    rsub = a.add_subparsers(dest="action", required=True)
    r = rsub.add_parser("keygen", help="create a reviewer's own signing key")
    r.add_argument("--out", required=True, help="file for the private key (keep it on the reviewer's device)")
    r = rsub.add_parser("enroll", help="tie a reviewer's public key to their id in the log")
    r.add_argument("--stream", required=True)
    r.add_argument("--reviewer-id", required=True)
    r.add_argument("--role", required=True)
    r.add_argument("--public-key", required=True)
    r.add_argument("--npi")
    r = rsub.add_parser(
        "verify-npi", help="check a reviewer in the public NPI registry and record the result"
    )
    r.add_argument("--stream")
    r.add_argument("--reviewer-id", required=True)
    r.add_argument("--npi", required=True)
    r.add_argument("--license-state", help="two-letter state that must list a licence, e.g. CA")
    r.add_argument("--valid-days", type=int, default=90, help="how long the check counts as current")
    r.add_argument("--dry-run", action="store_true", help="look up and print, don't record")
    r = rsub.add_parser(
        "record-license", help="record a state licence verification from the state board or a CVO"
    )
    r.add_argument("--stream")
    r.add_argument("--reviewer-id", required=True)
    r.add_argument("--state", required=True, help="two-letter state, e.g. CA")
    r.add_argument("--license", required=True, help="licence number as the board lists it")
    r.add_argument(
        "--status", required=True, help="status as the board shows it, e.g. active, expired, suspended"
    )
    r.add_argument("--source", required=True, help="where the status came from, e.g. ca-medical-board")
    r.add_argument("--license-expires", help="board expiry date, YYYY-MM-DD")
    r.add_argument(
        "--evidence-file", help="the board's record (PDF, page, API response); only its SHA-256 is logged"
    )
    r.add_argument("--valid-days", type=int, default=365, help="re-check at least this often")
    r.add_argument("--dry-run", action="store_true", help="print the event, don't record")
    a = sub.add_parser("create-org")
    a.add_argument("slug")
    a.add_argument("name")
    a = sub.add_parser("create-key")
    a.add_argument("org")
    a.add_argument("--scopes", nargs="+", required=True)
    a.add_argument("--label", default="")
    a = sub.add_parser("revoke-key")
    a.add_argument("prefix")
    a = sub.add_parser("create-stream")
    a.add_argument("org")
    a.add_argument("name")
    a.add_argument("--profile", default="generic.v1")
    sub.add_parser("checkpoint")
    sub.add_parser("profiles", help="list compliance profiles, including installed rule packs")
    a = sub.add_parser("rotate-signing-key")
    a.add_argument("--org", help="rotate this org's own key instead of the log's")
    sub.add_parser("signing-keys", help="list signing keys and where each is held (file or KMS)")
    a = sub.add_parser("create-org-key", help="give an org (customer) its own signing key")
    a.add_argument("org")
    a = sub.add_parser(
        "org-keys", help="an org's own public keys as a pin file for verdictlog verify --org-keys"
    )
    a.add_argument("org")
    a.add_argument("--out")
    args = p.parse_args(argv)
    if args.cmd == "demo":
        return cmd_demo(args)
    if args.cmd == "serve":
        return cmd_serve(args)
    if args.cmd == "witness":
        return cmd_witness(args)
    if args.cmd == "case":
        return cmd_case(args)
    if args.cmd == "completeness":
        return cmd_completeness(args)
    if args.cmd == "profiles":
        from .profiles import PROFILES

        for prof in PROFILES.values():
            print(f"{prof.name}  (v{prof.version}, {prof.tier}, from {prof.source}): {len(prof.rules)} rules")
            for rule in prof.rules:
                ref = f"  ({rule.reference})" if rule.reference else ""
                print(f"    [{rule.severity}] {rule.key}: {rule.title}{ref}")
        return 0
    if args.cmd == "db":
        return cmd_db(args)
    if args.cmd == "model-digest":
        if bool(args.path) == bool(args.ollama):
            p.error("give a model file or folder, or --ollama MODEL")
        return cmd_model_digest(args)
    if args.cmd == "reviewer":
        if args.action in ("verify-npi", "record-license") and not args.dry_run and not args.stream:
            p.error(f"{args.action} needs --stream (or --dry-run)")
        return cmd_reviewer(args)
    if args.cmd == "mcp-proxy":
        from .integrations.mcp import run_proxy

        cmd = args.command[1:] if args.command[:1] == ["--"] else args.command
        return run_proxy(
            cmd,
            args.stream,
            args.agent_id,
            args.model,
            args.model_version,
            args.fail_closed,
            args.subject,
            args.server_name,
            model_digest=args.model_digest,
        )
    if args.cmd == "mcp-server":
        from .integrations.mcp import run_server

        return run_server(
            args.stream, args.agent_id, args.model, args.model_version, model_digest=args.model_digest
        )
    return cmd_admin(args)


if __name__ == "__main__":
    sys.exit(main())
