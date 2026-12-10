import copy

import pytest
from pydantic import ValidationError

import verify as standalone  # sdk/verify.py
from app.crypto import Signer, verify_chain
from app.ledger import DecisionIn, append_decision, decision_payload, export_record
from app.models import Agent


def make_agent(session):
    agent = Agent(slug="bot-1", name="Bot", owner_handle="@me", api_key_hash="x" * 64, starting_capital=10_000)
    session.add(agent)
    session.commit()
    return agent


def test_chain_links_and_verifies(app):
    signer: Signer = app.state.signer
    with app.state.SessionLocal() as s:
        agent = make_agent(s)
        rows = [
            append_decision(s, signer, agent, DecisionIn(action="buy", instrument="BTC-USD", notional_usd=500,
                                                         model="m", strategy_version="v1"))[0],
            append_decision(s, signer, agent, DecisionIn(action="hold", model="m", strategy_version="v1"))[0],
            append_decision(s, signer, agent, DecisionIn(action="sell", instrument="BTC-USD", quantity=0.005,
                                                         model="m", strategy_version="v2"))[0],
        ]
    assert [r.seq for r in rows] == [1, 2, 3]
    assert rows[1].prev_hash == rows[0].record_hash
    records = [export_record(r) for r in rows]
    assert verify_chain(records, signer.public_key_hex) == (True, 3, None)
    # The independent verifier agrees with the server.
    assert standalone.check(records, signer.public_key_hex) == (True, 3, None)


def test_tampering_is_detected(app):
    signer = app.state.signer
    with app.state.SessionLocal() as s:
        agent = make_agent(s)
        rows = [append_decision(s, signer, agent, DecisionIn(action="buy", instrument="BTC-USD", quantity=0.01,
                                                             model="m", strategy_version="v1"))[0]
                for _ in range(3)]
    records = [export_record(r) for r in rows]

    edited = copy.deepcopy(records)
    edited[1]["record"]["decision"]["quantity"] = "0.02"
    ok, n, err = verify_chain(edited, signer.public_key_hex)
    assert not ok and n == 1 and "hash" in err

    dropped = records[:1] + records[2:]
    assert not verify_chain(dropped, signer.public_key_hex)[0]

    other_key = Signer.load_or_create(app.state.settings.signing_key_path + ".other").public_key_hex
    assert not standalone.check(records, other_key)[0]


def test_idempotency_key_returns_same_record(app):
    signer = app.state.signer
    with app.state.SessionLocal() as s:
        agent = make_agent(s)
        d = DecisionIn(action="hold", model="m", strategy_version="v1")
        first, created1 = append_decision(s, signer, agent, d, "abc")
        again, created2 = append_decision(s, signer, agent, d, "abc")
    assert created1 and not created2 and first.id == again.id


def test_reasoning_is_private_but_committed():
    d = DecisionIn(action="hold", model="m", strategy_version="v1", reasoning="secret plan")
    payload = decision_payload(d)
    assert "reasoning" not in payload and len(payload["reasoning_sha256"]) == 64


def test_numbers_are_canonical_strings():
    d = DecisionIn(action="buy", instrument="BTC-USD", quantity=100.0, model="m", strategy_version="v1")
    assert decision_payload(d)["quantity"] == "100"


@pytest.mark.parametrize("kwargs", [
    {"action": "buy", "instrument": "BTC-USD"},                                   # no size
    {"action": "buy", "instrument": "BTC-USD", "quantity": 1, "notional_usd": 5},  # both sizes
    {"action": "sell", "instrument": "BTC-USD", "notional_usd": 5},               # sell by notional
    {"action": "buy", "quantity": 1},                                             # no instrument
    {"action": "hold", "quantity": 1},                                            # hold with size
    {"action": "buy", "instrument": "btc", "quantity": 1},                        # bad instrument
])
def test_invalid_decisions_rejected(kwargs):
    with pytest.raises(ValidationError):
        DecisionIn(model="m", strategy_version="v1", **kwargs)
