from fastapi.testclient import TestClient

from proofdemo.main import create_app
from proofdemo.scenarios import correct_decision, run_suite, scenario_suite


def make_client(tmp_path, api_key="k-test"):
    app = create_app(database_url=f"sqlite:///{(tmp_path / 'p.db').as_posix()}",
                     key_path=str(tmp_path / "key.pem"), api_key=api_key)
    return TestClient(app)


def test_seeded_chain_verifies_and_report_catches_planted_problems(tmp_path):
    c = make_client(tmp_path)
    rep = c.get("/api/report").json()["body"]["report"]
    assert rep["chain_ok"] and rep["records_total"] > 300
    assert rep["flag_counts"]["denied_without_human"] == 2
    assert rep["flag_counts"]["non_clinical_denial"] == 1
    assert rep["flag_counts"]["rubber_stamp"] >= 3
    assert rep["flag_counts"]["no_member_notice"] == 1
    for path in ["/", "/report", "/test-report", "/verify", "/cases/PA-26017"]:
        assert c.get(path).status_code == 200, path


def test_insider_edit_is_detected_and_reset_restores(tmp_path):
    c = make_client(tmp_path)
    c.post("/demo/tamper", follow_redirects=False)
    rep = c.get("/api/report").json()["body"]["report"]
    assert not rep["chain_ok"] and "content does not match its hash" in rep["chain_error"]
    assert "Tampering detected" in c.get("/verify").text
    c.post("/demo/reset", follow_redirects=False)
    assert c.get("/api/report").json()["body"]["report"]["chain_ok"]


def test_events_api_appends_signed_record(tmp_path):
    c = make_client(tmp_path)
    ev = {"type": "determination", "case": "PA-99999", "decision": "deny",
          "decided_by": "auto", "reason_code": "x"}
    assert c.post("/api/events", json=ev).status_code == 401
    r = c.post("/api/events", json=ev, headers={"Authorization": "Bearer k-test"})
    assert r.status_code == 201
    seq = r.json()["record"]["seq"]
    bad = dict(ev, decision="maybe")
    assert c.post("/api/events", json=bad, headers={"Authorization": "Bearer k-test"}).status_code == 422
    case = c.get("/api/cases/PA-99999").json()
    assert case["events"][0]["seq"] == seq and "denied_without_human" in case["flags"]
    assert c.get("/api/report").json()["body"]["report"]["chain_ok"]


def test_writes_disabled_without_api_key(tmp_path):
    c = make_client(tmp_path, api_key="")
    r = c.post("/api/events", json={"type": "member_notice", "case": "X", "channel": "mail"},
               headers={"Authorization": "Bearer "})
    assert r.status_code == 403


def test_suite_finds_the_demo_ai_bugs():
    res = run_suite()
    assert res["scenarios"] == 50 and res["harmful"] > 0
    assert all(f["expected"] in ("approve", "pend") for f in res["failures"] if f["outcome"] == "harmful")
    assert all(correct_decision(x) == "approve" for x in scenario_suite() if x["red_flags"])
