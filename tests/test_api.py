from datetime import timedelta

import verify as standalone
from app.scoring import run_scoring
from app.util import utcnow


def create(client, **kw):
    body = {"name": "Momentum Bot", "owner_handle": "@me", **kw}
    r = client.post("/api/agents", json=body)
    assert r.status_code == 201, r.text
    return r.json()


def test_end_to_end(client, app):
    a = create(client)
    auth = {"Authorization": f"Bearer {a['api_key']}"}

    r = client.post("/api/decisions", headers={**auth, "Idempotency-Key": "k1"},
                    json={"action": "buy", "instrument": "BTC-USD", "notional_usd": 500,
                          "model": "claude-opus-5-5", "strategy_version": "v1", "reasoning": "test"})
    assert r.status_code == 201, r.text
    rec = r.json()
    assert rec["record"]["seq"] == 1 and "reasoning" not in rec["record"]["decision"]

    # Retry with the same key: same record, not a second one.
    r2 = client.post("/api/decisions", headers={**auth, "Idempotency-Key": "k1"},
                     json={"action": "buy", "instrument": "BTC-USD", "notional_usd": 500,
                           "model": "claude-opus-5-5", "strategy_version": "v1"})
    assert r2.status_code == 200 and r2.json()["hash"] == rec["hash"]

    client.post("/api/decisions", headers=auth, json={"action": "hold", "model": "m", "strategy_version": "v1"})

    data = client.get(f"/api/agents/{a['slug']}/records").json()
    assert len(data["records"]) == 2
    assert standalone.check(data["records"], data["public_key"]) == (True, 2, None)

    summary = run_scoring(app.state.SessionLocal, app.state.provider, app.state.settings,
                          now=utcnow() + timedelta(minutes=3))
    assert summary["fills"] == 1 and summary["errors"] == 0

    page = client.get(f"/a/{a['slug']}")
    assert page.status_code == 200
    assert "Public since day 1" in page.text and "Chain intact" in page.text
    badge = client.get(f"/a/{a['slug']}/badge.svg")
    assert badge.status_code == 200 and "tracking" in badge.text

    me = client.get("/api/agent", headers=auth).json()
    assert me["decisions"] == 2 and me["trades"] == 1


def test_auth_and_validation(client):
    assert client.post("/api/decisions", json={"action": "hold"}).status_code == 401
    a = create(client)
    auth = {"Authorization": f"Bearer {a['api_key']}"}
    bad = client.post("/api/decisions", headers=auth,
                      json={"action": "buy", "instrument": "BTC-USD", "model": "m", "strategy_version": "v1"})
    assert bad.status_code == 422


def test_private_agent_hidden_until_published(client):
    a = create(client, public=False)
    auth = {"Authorization": f"Bearer {a['api_key']}"}
    assert client.get(f"/a/{a['slug']}").status_code == 404
    assert client.get(f"/api/agents/{a['slug']}/records").status_code == 404
    assert client.get(f"/api/agents/{a['slug']}/records", headers=auth).status_code == 200
    client.post("/api/agent/publish", headers=auth)
    page = client.get(f"/a/{a['slug']}")
    assert page.status_code == 200 and "Private for 0 days" in page.text


def test_landing_pages_waitlist_and_admin(client):
    for path in ("/", "/guard", "/firms", "/start", "/docs/quickstart"):
        assert client.get(path).status_code == 200, path
    r = client.post("/waitlist", data={"email": "a@example.com", "variant": "guard", "note": "robinhood user"})
    assert r.status_code == 200 and "on the list" in r.text
    assert client.post("/waitlist", data={"email": "nope", "variant": "guard"}).status_code == 422

    assert client.get("/api/admin/stats").status_code == 403
    stats = client.get("/api/admin/stats", headers={"X-Admin-Token": "secret"}).json()
    assert stats["waitlist_by_variant"] == {"guard": 1}


def test_form_signup_shows_key_once(client):
    r = client.post("/start", data={"name": "Form Bot", "owner_handle": "@f", "starting_capital": "5000",
                                    "public": "on"})
    assert r.status_code == 200 and "al_" in r.text
