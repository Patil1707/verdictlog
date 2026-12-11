"""The `verdictlog` command.

    verdictlog demo                      # sample data + web console in one step
    verdictlog serve [--port 8030]       # run the ledger (settings from VL_* env vars)
    verdictlog witness --trust <hex>     # run an outside witness
    verdictlog verify --base URL --stream NAME --api-key KEY [...]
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
    verdictlog rotate-signing-key
    verdictlog db upgrade | current      # database schema (Alembic); see VL_AUTO_MIGRATE
"""
from __future__ import annotations

import argparse
import sys

ALL_SCOPES = ["events:write", "records:read", "checkpoints:write", "streams:admin", "reviewers:admin"]


def _session(settings):
    from sqlalchemy.orm import sessionmaker

    from .db import make_engine
    from .migrate import LEDGER, ensure_schema
    engine = make_engine(settings.database_url)
    ensure_schema(engine, LEDGER, auto_upgrade=settings.auto_migrate)
    return sessionmaker(engine, expire_on_commit=False)()


def cmd_db(args) -> int:
    import os

    from .config import Settings
    from .db import make_engine
    from . import migrate as M
    target = M.TARGETS[args.target]
    url = args.database_url or (Settings.from_env().database_url if args.target == "ledger"
                                else os.environ.get("VLW_DATABASE_URL", "sqlite:///./witness-data/witness.db"))
    engine = make_engine(url)
    if args.action == "current":
        print(f"{target.name}: at {M.current(engine, target) or 'no revision'} (latest {M.head(target)})")
        return 0
    if args.action == "upgrade":
        print(f"{target.name}: {M.ensure_schema(engine, target, auto_upgrade=True)}, now at {M.current(engine, target)}")
        return 0
    M.revision(engine, target, args.message, autogenerate=True)   # contributors only
    return 0


def _demo_npi(base: int) -> str:
    """A synthetic, check-digit-valid NPI (not a real provider)."""
    from .reviewers import npi_is_valid
    stem = f"1{base:08d}"
    return next(stem + str(d) for d in range(10) if npi_is_valid(stem + str(d)))


def _demo_events() -> list[dict]:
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
    from datetime import datetime, timedelta, timezone

    from .client import Fingerprinter
    from .reviewers import (ReviewerKey, SoftwarePasskey, credential_event, enrollment_event, evidence_viewed_event,
                            license_check_event)

    t0 = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
    ts = lambda minutes: (t0 + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
    fp = Fingerprinter("demo-only-fingerprint-secret-not-for-real-use")
    people = {"ph-101": "physician", "ph-102": "physician", "ph-103": "nurse", "ph-104": "physician",
              "nc-201": "non_clinical"}
    # ph-102 signs with a passkey (a software stand-in for Face ID / a security key); the rest with Ed25519 keys.
    keys = {rid: SoftwarePasskey() if rid == "ph-102" else ReviewerKey.generate() for rid in people}

    ev = []
    for n, (rid, role) in enumerate(people.items()):
        npi = _demo_npi(2026_0000 + n)
        if isinstance(keys[rid], SoftwarePasskey):
            enr = keys[rid].enrollment_event(rid, role, npi=npi)
            enr["occurred_at"] = ts(-3000)
        else:
            enr = enrollment_event(rid, keys[rid].public_hex, role, npi=npi, occurred_at=ts(-3000))
        ev.append(enr)
        if role != "non_clinical":
            ev.append(license_check_event(rid, "CA", f"A{n}0912", "active", source="demo-state-board",
                                          license_expires="2028-06-30", evidence_sha256=fp.digest(f"board-{rid}"),
                                          checked_at=t0 - timedelta(days=3)))
            bad = rid == "ph-104"
            lookup = {"found": True, "enumeration_type": "NPI-1", "status": "D" if bad else "A",
                      "response_sha256": fp.digest(f"registry-{rid}"),
                      "taxonomies": [{"code": "207R00000X", "primary": True, "state": "CA", "license": f"A{n}0912"}]}
            ev.append(credential_event(rid, npi, lookup, license_state="CA", source="demo-registry",
                                       checked_at=t0 - timedelta(days=2)))

    def ai(s, out, v, at):
        return {"type": "decision.proposed", "subject": s, "outcome": out, "confidence": "0.86", "occurred_at": ts(at),
                "attrs": {"jurisdiction": "NV" if s == "case-1008" else "CA"},
                "actor": {"type": "ai", "id": "pa-agent", "model": "pa-model", "model_version": v},
                "policy": {"id": "LS-MRI", "version": "3"}, "reasons": ["therapy<6w"] if out == "deny" else [],
                "evidence": {"clinical_inputs": fp.digest(f"chart-{s}")}}

    def viewed(s, rid, at, ms):
        return evidence_viewed_event(s, rid, people[rid], {"clinical_notes": fp.digest(f"notes-{s}"),
                                                           "imaging_request": fp.digest(f"order-{s}")},
                                     duration_ms=ms, occurred_at=ts(at))

    def rv(s, out, ms, rid, at, sign=True):
        e = {"type": "decision.reviewed", "subject": s, "outcome": out, "duration_ms": ms, "occurred_at": ts(at),
             "actor": {"type": "human", "id": rid, "role": people[rid]}}
        return keys[rid].sign(e) if sign else e

    def fin(s, out, at, human=True):
        actor = {"type": "human", "id": "dr-201", "role": "physician"} if human else {"type": "system", "id": "rules-engine"}
        return {"type": "decision.finalized", "subject": s, "outcome": out, "actor": actor, "occurred_at": ts(at)}

    def note(s, at):
        return {"type": "decision.notified", "subject": s, "actor": {"type": "system", "id": "mailer"},
                "occurred_at": ts(at)}

    reviewers = ["ph-101", "ph-102", "ph-103"]
    for i in range(1, 25):
        s = f"case-{1000 + i}"
        v = "2.3" if i < 12 else "2.4"
        m = i * 60
        rid = reviewers[i % 3]
        if i % 3 == 0:
            ev += [ai(s, "approve", v, m), fin(s, "approve", m + 1, human=False), note(s, m + 2)]
        elif i == 7:
            ev += [ai(s, "deny", v, m), fin(s, "deny", m + 1, human=False), note(s, m + 2)]          # no clinician
        elif i == 10:
            ev += [ai(s, "deny", v, m), viewed(s, "nc-201", m + 1, 20_000),
                   rv(s, "deny", 25_000, "nc-201", m + 2), fin(s, "deny", m + 3), note(s, m + 4)]  # non-clinical
        elif i == 14:
            ev += [ai(s, "deny", v, m), viewed(s, rid, m + 1, 9_000), rv(s, "deny", 18_000, rid, m + 2),
                   fin(s, "deny", m + 3), note(s, m + 4)]                                           # short review
        elif i == 16:
            ev += [ai(s, "deny", v, m), viewed(s, rid, m + 1, 200_000), rv(s, "deny", 400_000, rid, m + 8, sign=False),
                   fin(s, "deny", m + 9), note(s, m + 10)]                                          # unsigned
        elif i == 17:
            ev += [ai(s, "deny", v, m), viewed(s, "ph-104", m + 1, 200_000), rv(s, "deny", 420_000, "ph-104", m + 8),
                   fin(s, "deny", m + 9), note(s, m + 10)]                                          # failed credential
        elif i == 20:
            ev += [ai(s, "deny", v, m), rv(s, "deny", 18_000, rid, m + 1), fin(s, "deny", m + 2), note(s, m + 3)]  # opened nothing
        elif i == 22:
            ev += [ai(s, "deny", v, m), viewed(s, rid, m + 1, 300_000), rv(s, "approve", 540_000, rid, m + 10),
                   fin(s, "approve", m + 11)]                                                       # not notified
        else:
            out = "approve" if i % 2 else "deny"
            ms = 300_000 + i * 9_000
            ev += [ai(s, "deny", v, m), viewed(s, rid, m + 1, ms // 2), rv(s, out, ms, rid, m + 7),
                   fin(s, out, m + 8), note(s, m + 9)]
    return ev


def cmd_demo(args) -> int:
    from sqlalchemy import select

    from . import service
    from .config import Settings
    from .keys import KeyRing
    from .models import Org
    settings = Settings(database_url=f"sqlite:///{args.dir}/demo.db", keys_dir=f"{args.dir}/keys",
                        checkpoint_interval_seconds=15)
    keys = KeyRing(settings.keys_dir)
    s = _session(settings)
    org = s.scalars(select(Org).where(Org.slug == "demo")).first()
    if not org:
        org = service.create_org(s, "demo", "Demo Health Plan")
        service.create_stream(s, org, "prior-auth", "us.prior_auth.v2")
        s.commit()
        service.append(s, keys, org, "prior-auth", _demo_events())
        st = service.get_stream(s, org, "prior-auth")
        service.create_checkpoint(s, keys, org, st, settings.log_origin)
    token = service.create_api_key(s, org, ALL_SCOPES, label="demo")
    s.commit()
    s.close()
    url = f"http://localhost:{args.port}"
    signin = f"{url}/console/#key={token}"
    print("\nVerdictlog demo is ready (synthetic data only).\n", flush=True)
    print(f"  Console:  {signin}")
    print(f"  API key:  {token}")
    print(f"  API docs: {url}/docs\n")
    print("The console link signs you in. Data lives in", args.dir, "\n", flush=True)
    if args.no_serve:
        return 0
    import threading
    import webbrowser

    import uvicorn

    from .api import create_app
    if not args.no_browser:
        threading.Timer(1.5, lambda: webbrowser.open(signin)).start()
    print("Press Ctrl+C to stop.", flush=True)
    uvicorn.run(create_app(settings), host="127.0.0.1", port=args.port, log_level="warning")
    return 0


def _client_from_env():
    import os

    from .client import Verdictlog
    key = os.environ.get("VL_API_KEY")
    if not key:
        raise SystemExit("set VL_API_KEY to a Verdictlog API key (and VL_BASE_URL if not http://127.0.0.1:8030)")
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
            ev = R.license_check_event(args.reviewer_id, args.state, args.license, args.status, args.source,
                                       license_expires=args.license_expires, valid_days=args.valid_days,
                                       evidence_sha256=evidence)
        except ValueError as e:
            raise SystemExit(f"error: {e}")
        print(f"Licence {ev['attrs']['license_state']} {args.license}: {ev['outcome'].upper()}"
              + (f"  ({', '.join(ev['reasons'])})" if ev["reasons"] else "")
              + f"; counts as current until {ev['attrs']['expires_at']}")
        if args.dry_run:
            print(json.dumps(ev, indent=2))
            return 0 if ev["outcome"] == "verified" else 2
        rec = _client_from_env().log(args.stream, ev)
        print(f"Recorded licence check at record {rec['entry']['seq']}")
        return 0 if ev["outcome"] == "verified" else 2
    # verify-npi
    lookup = R.lookup_npi(args.npi)
    ev = R.credential_event(args.reviewer_id, args.npi, lookup, license_state=args.license_state,
                            valid_days=args.valid_days)
    print(f"NPI {args.npi}: {ev['outcome'].upper()}" + (f"  ({', '.join(ev['reasons'])})" if ev["reasons"] else ""))
    for t in lookup.get("taxonomies", []):
        print(f"    taxonomy {t['code']} {t.get('desc') or ''}  state={t.get('state')}  license_listed={bool(t.get('license'))}"
              + ("  (primary)" if t.get("primary") else ""))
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
    for i in range(attempts):
        try:
            keys = [k["public_key"] for k in httpx.get(url.rstrip("/") + "/v1/keys", timeout=5).json()["keys"]]
            print(f"witness: trusting {len(keys)} key(s) from {url} (trust on first use)", file=sys.stderr, flush=True)
            return keys
        except (httpx.HTTPError, ValueError, KeyError):
            time.sleep(2)
    raise SystemExit(f"could not read keys from {url}")


def cmd_witness(args) -> int:
    import uvicorn

    from .witness import create_witness_app
    trusted = list(args.trust or [])
    if args.trust_url:
        trusted += _fetch_log_keys(args.trust_url)
    if not trusted:
        raise SystemExit("give --trust <public key hex> or --trust-url <ledger URL>")
    app = create_witness_app(args.database_url, args.keys_dir, trusted)
    uvicorn.run(app, host=args.host, port=args.port)
    return 0


def cmd_admin(args) -> int:
    from sqlalchemy import select

    from . import service
    from .config import Settings
    from .keys import KeyRing
    from .models import Org, Stream
    settings = Settings.from_env()
    keys = KeyRing(settings.keys_dir)
    with _session(settings) as s:
        def org_by_slug(slug):
            org = s.scalars(select(Org).where(Org.slug == slug)).first()
            if not org:
                sys.exit(f"no org '{slug}'")
            return org

        if args.cmd == "create-org":
            org = service.create_org(s, args.slug, args.name); s.commit()
            print(f"created org {org.slug}")
        elif args.cmd == "create-key":
            token = service.create_api_key(s, org_by_slug(args.org), args.scopes, args.label); s.commit()
            print("API key (shown once, store it securely):")
            print(token)
        elif args.cmd == "revoke-key":
            ok = service.revoke_api_key(s, args.prefix); s.commit()
            print("revoked" if ok else "no such key")
        elif args.cmd == "create-stream":
            st = service.create_stream(s, org_by_slug(args.org), args.name, args.profile); s.commit()
            print(f"created stream {st.name} ({st.profile})")
        elif args.cmd == "checkpoint":
            for st in s.scalars(select(Stream)).all():
                cp = service.create_checkpoint(s, keys, s.get(Org, st.org_id), st, settings.log_origin)
                print(f"{st.name}: " + (f"checkpoint at size {cp.tree_size}" if cp else "nothing new"))
        elif args.cmd == "rotate-signing-key":
            print(f"new active signing key {keys.rotate()}; restart servers to pick it up")
    return 0


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["verify"]:
        from .verifier import main as verify_main
        return verify_main(argv[1:])

    p = argparse.ArgumentParser(prog="verdictlog", description="Tamper-evident records of AI decisions.")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("demo", help="set up sample data and open the web console")
    a.add_argument("--port", type=int, default=8030); a.add_argument("--dir", default="./verdictlog-demo")
    a.add_argument("--no-serve", action="store_true")
    a.add_argument("--no-browser", action="store_true", help="don't open the console in a browser")
    a = sub.add_parser("serve", help="run the ledger server")
    a.add_argument("--host", default="127.0.0.1"); a.add_argument("--port", type=int, default=8030)
    a = sub.add_parser("witness", help="run an outside witness")
    a.add_argument("--trust", nargs="+", help="log public key(s), hex")
    a.add_argument("--trust-url", help="read the log's keys from this ledger URL on start (local trials only)")
    a.add_argument("--host", default="127.0.0.1"); a.add_argument("--port", type=int, default=8040)
    a.add_argument("--database-url", default="sqlite:///./witness-data/witness.db")
    a.add_argument("--keys-dir", default="./witness-data/keys")
    sub.add_parser("verify", help="verify a stream independently (see verdictlog verify -h)")
    for name, help_ in (("mcp-proxy", "record every tool call an agent makes through an MCP server"),
                        ("mcp-server", "MCP tools that let an agent log its decisions and check the record")):
        a = sub.add_parser(name, help=help_)
        a.add_argument("--stream", required=True)
        a.add_argument("--agent-id", default="mcp-agent")
        a.add_argument("--model", help="model name of the agent, if known")
        a.add_argument("--model-version")
        if name == "mcp-proxy":
            a.add_argument("--subject", help="case or session reference (default: a new id per run)")
            a.add_argument("--server-name", help="name of the upstream server in the records (default: its command)")
            a.add_argument("--fail-closed", action="store_true",
                           help="refuse a tool call if it cannot be recorded")
            a.add_argument("command", nargs=argparse.REMAINDER, help="-- then the upstream server command")
    a = sub.add_parser("db", help="database schema: upgrade, show the current revision, or write a new migration")
    a.add_argument("action", choices=["upgrade", "current", "revision"])
    a.add_argument("--target", choices=["ledger", "witness"], default="ledger")
    a.add_argument("--database-url", help="default: VL_DATABASE_URL (ledger) or VLW_DATABASE_URL (witness)")
    a.add_argument("-m", "--message", default="schema change", help="for `revision`")
    a = sub.add_parser("reviewer", help="reviewer keys, enrolment and credential checks (proof of clinical review)")
    rsub = a.add_subparsers(dest="action", required=True)
    r = rsub.add_parser("keygen", help="create a reviewer's own signing key")
    r.add_argument("--out", required=True, help="file for the private key (keep it on the reviewer's device)")
    r = rsub.add_parser("enroll", help="tie a reviewer's public key to their id in the log")
    r.add_argument("--stream", required=True); r.add_argument("--reviewer-id", required=True)
    r.add_argument("--role", required=True); r.add_argument("--public-key", required=True); r.add_argument("--npi")
    r = rsub.add_parser("verify-npi", help="check a reviewer in the public NPI registry and record the result")
    r.add_argument("--stream"); r.add_argument("--reviewer-id", required=True); r.add_argument("--npi", required=True)
    r.add_argument("--license-state", help="two-letter state that must list a licence, e.g. CA")
    r.add_argument("--valid-days", type=int, default=90, help="how long the check counts as current")
    r.add_argument("--dry-run", action="store_true", help="look up and print, don't record")
    r = rsub.add_parser("record-license", help="record a state licence verification from the state board or a CVO")
    r.add_argument("--stream"); r.add_argument("--reviewer-id", required=True)
    r.add_argument("--state", required=True, help="two-letter state, e.g. CA")
    r.add_argument("--license", required=True, help="licence number as the board lists it")
    r.add_argument("--status", required=True, help="status as the board shows it, e.g. active, expired, suspended")
    r.add_argument("--source", required=True, help="where the status came from, e.g. ca-medical-board")
    r.add_argument("--license-expires", help="board expiry date, YYYY-MM-DD")
    r.add_argument("--evidence-file", help="the board's record (PDF, page, API response); only its SHA-256 is logged")
    r.add_argument("--valid-days", type=int, default=365, help="re-check at least this often")
    r.add_argument("--dry-run", action="store_true", help="print the event, don't record")
    a = sub.add_parser("create-org"); a.add_argument("slug"); a.add_argument("name")
    a = sub.add_parser("create-key"); a.add_argument("org"); a.add_argument("--scopes", nargs="+", required=True)
    a.add_argument("--label", default="")
    a = sub.add_parser("revoke-key"); a.add_argument("prefix")
    a = sub.add_parser("create-stream"); a.add_argument("org"); a.add_argument("name")
    a.add_argument("--profile", default="generic.v1")
    sub.add_parser("checkpoint")
    sub.add_parser("profiles", help="list compliance profiles, including installed rule packs")
    sub.add_parser("rotate-signing-key")
    args = p.parse_args(argv)
    if args.cmd == "demo":
        return cmd_demo(args)
    if args.cmd == "serve":
        return cmd_serve(args)
    if args.cmd == "witness":
        return cmd_witness(args)
    if args.cmd == "profiles":
        from .profiles import PROFILES
        for p in PROFILES.values():
            print(f"{p.name}  (v{p.version}, {p.tier}, from {p.source}): {len(p.rules)} rules")
            for r in p.rules:
                print(f"    [{r.severity}] {r.key}: {r.title}" + (f"  ({r.reference})" if r.reference else ""))
        return 0
    if args.cmd == "db":
        return cmd_db(args)
    if args.cmd == "reviewer":
        if args.action in ("verify-npi", "record-license") and not args.dry_run and not args.stream:
            p.error(f"{args.action} needs --stream (or --dry-run)")
        return cmd_reviewer(args)
    if args.cmd == "mcp-proxy":
        from .integrations.mcp import run_proxy
        cmd = args.command[1:] if args.command[:1] == ["--"] else args.command
        return run_proxy(cmd, args.stream, args.agent_id, args.model, args.model_version, args.fail_closed,
                         args.subject, args.server_name)
    if args.cmd == "mcp-server":
        from .integrations.mcp import run_server
        return run_server(args.stream, args.agent_id, args.model, args.model_version)
    return cmd_admin(args)


if __name__ == "__main__":
    sys.exit(main())
