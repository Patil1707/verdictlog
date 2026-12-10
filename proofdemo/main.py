"""Decision-proof demo server.

Run:  python -m uvicorn proofdemo.main:get_app --factory --port 8020
"""
from __future__ import annotations

import hmac
import json
import os
import threading
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError
from sqlalchemy import delete
from sqlalchemy.orm import Session, sessionmaker

from app.crypto import Signer, verify_chain
from app.db import make_engine

from .ledger import append_event, count_records, event_adapter, export_record, stream_records
from .models import Base, Record
from .report import FLAG_TEXT, SEVERITY, build_cases, compliance_report, sign_report
from .scenarios import run_suite
from .seed import seed

HERE = Path(__file__).parent
STREAM = "demo-health-plan"


def create_app(database_url: str | None = None, key_path: str | None = None,
               api_key: str | None = None, auto_seed: bool = True) -> FastAPI:
    database_url = database_url or os.environ.get("PROOFDEMO_DATABASE_URL", "sqlite:///./data/proofdemo.db")
    key_path = key_path or os.environ.get("PROOFDEMO_SIGNING_KEY_PATH", "./data/proofdemo_signing_key.pem")
    api_key = api_key if api_key is not None else os.environ.get("PROOFDEMO_API_KEY")

    engine = make_engine(database_url)
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(engine, expire_on_commit=False)
    signer = Signer.load_or_create(key_path)
    write_lock = threading.Lock()

    if auto_seed:
        with SessionLocal() as s, write_lock:
            if count_records(s, STREAM) == 0:
                seed(s, signer, STREAM)

    app = FastAPI(title="Decision Proof demo", docs_url="/api-docs", redoc_url=None)
    app.mount("/static", StaticFiles(directory=HERE.parent / "app" / "static"), name="static")
    templates = Jinja2Templates(directory=HERE / "templates")
    templates.env.globals.update(FLAG_TEXT=FLAG_TEXT, SEVERITY=SEVERITY)

    def get_session():
        with SessionLocal() as s:
            yield s

    def page(request: Request, name: str, **ctx) -> HTMLResponse:
        return templates.TemplateResponse(request, name, ctx)

    # ---------- pages ----------
    @app.get("/", response_class=HTMLResponse)
    def dashboard(request: Request, flag: str | None = None, session: Session = Depends(get_session)):
        records = stream_records(session, STREAM)
        report = compliance_report(records, signer.public_key_hex, STREAM)
        cases = list(build_cases(records).values())
        cases.reverse()
        if flag in FLAG_TEXT:
            cases = [c for c in cases if flag in c["flags"]]
        return page(request, "dashboard.html", report=report, cases=cases, flag=flag)

    @app.get("/cases/{ref}", response_class=HTMLResponse)
    def case_page(ref: str, request: Request, session: Session = Depends(get_session)):
        case = build_cases(stream_records(session, STREAM)).get(ref)
        if not case:
            raise HTTPException(404, "case not found")
        return page(request, "case.html", case=case)

    @app.get("/verify", response_class=HTMLResponse)
    def verify_page(request: Request, session: Session = Depends(get_session)):
        exported = [export_record(r) for r in stream_records(session, STREAM)]
        ok, n, err = verify_chain(exported, signer.public_key_hex)
        return page(request, "verify.html", ok=ok, n=n, total=len(exported), err=err,
                    public_key=signer.public_key_hex, head=exported[-1]["hash"] if exported else None)

    @app.get("/report", response_class=HTMLResponse)
    def report_page(request: Request, session: Session = Depends(get_session)):
        signed = sign_report(compliance_report(stream_records(session, STREAM), signer.public_key_hex, STREAM), signer)
        return page(request, "report.html", signed=signed, r=signed["body"]["report"])

    @app.get("/test-report", response_class=HTMLResponse)
    def test_report(request: Request):
        signed = sign_report(run_suite(), signer)
        return page(request, "test_report.html", signed=signed, t=signed["body"]["report"])

    # ---------- demo controls ----------
    @app.post("/demo/tamper")
    def tamper(session: Session = Depends(get_session)):
        """Simulate an insider quietly rewriting an auto-denial as a human decision."""
        records = stream_records(session, STREAM)
        cases = build_cases(records)
        target_case = next((c for c in cases.values() if "denied_without_human" in c["flags"]), None)
        if target_case:
            seq = next(e["seq"] for e in target_case["events"] if e["event"]["type"] == "determination")
            row = next(r for r in records if r.seq == seq)
            rec = json.loads(row.record_json)
            rec["event"]["decided_by"] = "human"
            rec["event"]["reason_code"] = "clinical_review"
            row.record_json = json.dumps(rec, sort_keys=True, separators=(",", ":"))
            session.commit()
        return RedirectResponse("/verify", status_code=303)

    @app.post("/demo/reset")
    def reset(session: Session = Depends(get_session)):
        with write_lock:
            session.execute(delete(Record).where(Record.stream == STREAM))
            session.commit()
            seed(session, signer, STREAM)
        return RedirectResponse("/", status_code=303)

    # ---------- API ----------
    @app.get("/api/public-key")
    def public_key():
        return {"algorithm": "Ed25519", "public_key": signer.public_key_hex}

    @app.get("/api/records")
    def api_records(session: Session = Depends(get_session)):
        return {"agent": STREAM, "public_key": signer.public_key_hex,
                "records": [export_record(r) for r in stream_records(session, STREAM)]}

    @app.get("/api/report")
    def api_report(session: Session = Depends(get_session)):
        return sign_report(compliance_report(stream_records(session, STREAM), signer.public_key_hex, STREAM), signer)

    @app.get("/api/cases/{ref}")
    def api_case(ref: str, session: Session = Depends(get_session)):
        case = build_cases(stream_records(session, STREAM)).get(ref)
        if not case:
            raise HTTPException(404, "case not found")
        return case

    @app.post("/api/events", status_code=201)
    async def api_event(request: Request, authorization: str | None = Header(None),
                        session: Session = Depends(get_session)):
        if not api_key:
            raise HTTPException(403, "writes are disabled: set PROOFDEMO_API_KEY to enable the events API")
        token = (authorization or "").removeprefix("Bearer ").strip()
        if not hmac.compare_digest(token, api_key):
            raise HTTPException(401, "invalid API key")
        try:
            event = event_adapter.validate_python(await request.json())
        except (ValidationError, ValueError) as e:
            raise HTTPException(422, str(e)) from None
        with write_lock:
            row = append_event(session, signer, STREAM, event)
            session.commit()
        return export_record(row)

    return app


def get_app() -> FastAPI:
    return create_app()
