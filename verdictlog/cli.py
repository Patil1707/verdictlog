"""The `verdictlog` command.

    verdictlog demo                      # sample data + web console in one step
    verdictlog serve [--port 8030]       # run the ledger (settings from VL_* env vars)
    verdictlog witness --trust <hex>     # run an outside witness
    verdictlog verify --base URL --stream NAME --api-key KEY [...]
    verdictlog mcp-proxy --stream S -- <upstream MCP server command>   # record every tool call
    verdictlog mcp-server --stream S                                   # tools to log decisions

Admin (org and key creation is deliberately not exposed over HTTP):
    verdictlog create-org acme "Acme Health"
    verdictlog create-key acme --scopes events:write records:read --label prod
    verdictlog create-stream acme prior-auth --profile us.prior_auth.v1
    verdictlog revoke-key <prefix>
    verdictlog checkpoint
    verdictlog rotate-signing-key
"""
from __future__ import annotations

import argparse
import sys

ALL_SCOPES = ["events:write", "records:read", "checkpoints:write", "streams:admin"]


def _session(settings):
    from sqlalchemy.orm import sessionmaker

    from .db import make_engine
    from .models import Base
    engine = make_engine(settings.database_url)
    Base.metadata.create_all(engine)
    return sessionmaker(engine, expire_on_commit=False)()


def _demo_events() -> list[dict]:
    """A small, synthetic prior-auth story with a few problems to find."""
    def ai(s, out, v="2.4"):
        return {"type": "decision.proposed", "subject": s, "outcome": out, "confidence": "0.86",
                "actor": {"type": "ai", "id": "pa-agent", "model": "pa-model", "model_version": v},
                "policy": {"id": "LS-MRI", "version": "3"}, "reasons": ["therapy<6w"] if out == "deny" else []}

    def rv(s, out, ms, role="physician"):
        return {"type": "decision.reviewed", "subject": s, "outcome": out, "duration_ms": ms,
                "actor": {"type": "human", "id": f"{role[:2]}-{int(s[-2:]) + 100}", "role": role}}

    def fin(s, out, human=True):
        actor = {"type": "human", "id": "dr-201", "role": "physician"} if human else {"type": "system", "id": "rules-engine"}
        return {"type": "decision.finalized", "subject": s, "outcome": out, "actor": actor}

    def note(s):
        return {"type": "decision.notified", "subject": s, "actor": {"type": "system", "id": "mailer"}}

    ev = []
    for i in range(1, 25):
        s = f"case-{1000 + i}"
        version = "2.3" if i < 12 else "2.4"
        if i % 3 == 0:
            ev += [ai(s, "approve", version), fin(s, "approve", human=False), note(s)]
        elif i == 7:
            ev += [ai(s, "deny", version), fin(s, "deny", human=False), note(s)]            # no clinician
        elif i == 10:
            ev += [ai(s, "deny", version), rv(s, "deny", 25_000, "non_clinical"), fin(s, "deny"), note(s)]
        elif i in (14, 20):
            ev += [ai(s, "deny", version), rv(s, "deny", 18_000), fin(s, "deny"), note(s)]   # rubber stamp
        elif i == 22:
            ev += [ai(s, "deny", version), rv(s, "approve", 540_000), fin(s, "approve")]    # not notified
        else:
            out = "approve" if i % 2 else "deny"
            ev += [ai(s, "deny", version), rv(s, out, 300_000 + i * 9_000), fin(s, out), note(s)]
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
        service.create_stream(s, org, "prior-auth", "us.prior_auth.v1")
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
