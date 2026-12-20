"""Stored Merkle nodes: roots and proofs from O(log n) stored subtrees, written as records are
appended, filled in for existing logs by migration 0003, checked by the self-check."""

import logging

import pytest
from _db import db_url
from alembic import command
from sqlalchemy import event, inspect, update
from sqlalchemy.orm import sessionmaker

from verdictlog import guard, merkle, migrate, service
from verdictlog.db import make_engine
from verdictlog.keys import KeyRing
from verdictlog.migrate import LEDGER, ensure_schema, upgrade
from verdictlog.models import MerkleNode, Record, Stream
from verdictlog.selfcheck import SelfChecker


def leaves(n):
    return [merkle.leaf_hash(f"entry-{i}".encode()) for i in range(n)]


@pytest.mark.parametrize("n", [*range(70), 127, 128, 129, 255, 256, 257, 1000])
def test_trees_from_stored_subtrees_match_the_reference(n):
    lv = leaves(n)
    nodes = {(0, i): h for i, h in enumerate(lv)} | {(a, b): h for a, b, h in merkle.perfect_nodes(lv)}
    get = lambda start, size: nodes[(size.bit_length() - 1, start // size)]
    assert merkle.root_from(get, n) == merkle.root(lv)
    for i in range(n) if n <= 70 else (0, 1, n // 2, n - 2, n - 1):
        assert merkle.inclusion_proof_from(get, i, n) == merkle.inclusion_proof(i, lv)
    for m in range(1, n + 1) if n <= 70 else (1, 2, n // 3, n - 1, n):
        assert merkle.consistency_proof_from(get, m, n) == merkle.consistency_proof(m, lv)


def test_frontier_and_node_counts():
    assert merkle.frontier(0) == []
    assert merkle.frontier(13) == [(3, 0), (2, 2), (0, 12)]  # 8 + 4 + 1
    for n in range(1, 300):
        assert len(list(merkle.perfect_nodes(leaves(n)))) == n - bin(n).count("1")


@pytest.fixture
def ledger(tmp_path):
    engine = make_engine(db_url(tmp_path))
    ensure_schema(engine, LEDGER)
    S = sessionmaker(engine, expire_on_commit=False)
    keys = KeyRing(tmp_path / "keys")
    with S() as s:
        org = service.create_org(s, "acme", "Acme")
        service.create_stream(s, org, "pa", "generic.v1")
        s.commit()
    return {"engine": engine, "S": S, "keys": keys, "org_id": org.id}


def add(led, n, batch=1):
    with led["S"]() as s:
        org = s.get(service.Org, led["org_id"])
        done = 0
        while done < n:
            k = min(batch, n - done)
            evs = [
                {
                    "type": "action.executed",
                    "subject": f"c-{done + i}",
                    "actor": {"type": "system", "id": "x"},
                }
                for i in range(k)
            ]
            service.append(s, led["keys"], org, "pa", evs)
            done += k


def stored(led):
    with led["S"]() as s:
        st = s.query(Stream).one()
        rows = s.query(Record).filter(Record.stream_id == st.id).order_by(Record.seq).all()
        nodes = {(n.level, n.idx): n.hash for n in s.query(MerkleNode).filter(MerkleNode.stream_id == st.id)}
    return [bytes.fromhex(r.leaf_hash) for r in rows], nodes


@pytest.mark.parametrize("batch", [1, 3, 64])
def test_appends_write_exactly_the_perfect_subtrees(ledger, batch):
    add(ledger, 77, batch)
    lv, nodes = stored(ledger)
    assert nodes == {(a, b): h.hex() for a, b, h in merkle.perfect_nodes(lv)}


def test_checkpoints_and_proofs_from_nodes_verify(ledger):
    add(ledger, 41, batch=5)
    with ledger["S"]() as s:
        st = s.query(Stream).one()
        org = s.get(service.Org, st.org_id)
        cp_old = service.create_checkpoint(s, ledger["keys"], org, st)
    add(ledger, 29, batch=7)
    lv, _ = stored(ledger)
    with ledger["S"]() as s:
        st = s.query(Stream).one()
        org = s.get(service.Org, st.org_id)
        cp = service.create_checkpoint(s, ledger["keys"], org, st)
        assert cp.root_hash == merkle.root(lv).hex()
        for seq in (1, 2, 33, 64, 65, 70):
            p = service.inclusion(s, st, seq)
            proof = [bytes.fromhex(x) for x in p["proof"]]
            assert merkle.verify_inclusion(seq - 1, 70, lv[seq - 1], proof, bytes.fromhex(cp.root_hash))
        c = service.consistency(s, st, cp_old.tree_size, cp.tree_size)
        proof = [bytes.fromhex(x) for x in c["proof"]]
        assert merkle.verify_consistency(
            41, 70, bytes.fromhex(cp_old.root_hash), bytes.fromhex(cp.root_hash), proof
        )


def test_a_checkpoint_reads_a_few_rows_not_the_whole_log(ledger):
    add(ledger, 1500, batch=500)
    rows_read = []

    def count(conn, cursor, statement, params, context, executemany):
        if statement.lstrip().upper().startswith("SELECT"):
            rows_read.append(statement)

    with ledger["S"]() as s:
        st = s.query(Stream).one()
        org = s.get(service.Org, st.org_id)
        event.listen(ledger["engine"], "after_cursor_execute", count)
        try:
            root = service.tree_root(s, st, 1500)
            cp = service.create_checkpoint(s, ledger["keys"], org, st)
            proof = service.inclusion(s, st, 777)
        finally:
            event.remove(ledger["engine"], "after_cursor_execute", count)
    assert root.hex() == cp.root_hash
    assert len(rows_read) <= 12, rows_read  # two per tree computation, plus checkpoint lookups
    assert all("records.entry_json" not in q for q in rows_read)
    assert len(proof["proof"]) == 11  # ceil(log2(1500))


def test_a_missing_node_is_rebuilt_from_the_records(ledger, caplog):
    add(ledger, 20, batch=20)
    lv, _ = stored(ledger)
    with ledger["S"]() as s:
        guard.remove(s.connection())
        s.query(MerkleNode).filter(MerkleNode.level == 4).delete()  # the root of 20 is 16 + 4
        s.commit()
    with ledger["S"]() as s, caplog.at_level(logging.WARNING, "verdictlog.service"):
        assert service.tree_root(s, s.query(Stream).one(), 20) == merkle.root(lv)
    assert "is missing; rebuilding it from the records" in caplog.text


def test_self_check_catches_a_changed_node(ledger):
    add(ledger, 12, batch=4)
    checker = SelfChecker(ledger["S"], ledger["keys"], interval=0)
    assert checker.run()[0]["status"] == "ok"
    with ledger["S"]() as s:
        guard.remove(s.connection())
        s.execute(update(MerkleNode).where(MerkleNode.level == 2, MerkleNode.idx == 1).values(hash="00" * 32))
        s.commit()
    res = checker.run()[0]
    assert res["status"] == "failed" and "records 5-8" in res["error"]


def test_the_guard_refuses_changing_nodes(ledger):
    add(ledger, 4)
    with ledger["S"]() as s, pytest.raises(Exception, match="append-only"):
        s.execute(update(MerkleNode).values(hash="00" * 32))
        s.commit()
    assert guard.is_installed(ledger["engine"]) is True


def test_migration_fills_in_nodes_for_existing_logs(tmp_path):
    engine = make_engine(db_url(tmp_path, "old"))
    S = sessionmaker(engine, expire_on_commit=False)
    led = {"engine": engine, "S": S, "keys": KeyRing(tmp_path / "keys")}
    ensure_schema(engine, LEDGER)
    with S() as s:
        org = service.create_org(s, "acme", "Acme")
        service.create_stream(s, org, "pa", "generic.v1")
        s.commit()
    led["org_id"] = org.id
    add(led, 37, batch=10)
    lv, before = stored(led)
    migrate._run(engine, LEDGER, command.downgrade, "0002")  # back to a schema without stored nodes
    assert "merkle_nodes" not in inspect(engine).get_table_names()
    upgrade(engine, LEDGER)
    _, after = stored(led)
    assert after == before == {(a, b): h.hex() for a, b, h in merkle.perfect_nodes(lv)}
    assert guard.is_installed(engine) is True
