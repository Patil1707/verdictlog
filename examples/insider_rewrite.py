"""Play the smartest dishonest insider: rewrite history AND re-sign it with the ledger's own key.

insider_edit.py changes one record and is caught because its seal no longer matches. This
insider goes further. With the database and the ledger's signing key in hand, they:

  1. drop the database's append-only guard (the owner of a database can),
  2. erase one embarrassing case: a denial no clinician ever reviewed (default), or with
     --mode edit, change a doctor's 35-second review to 6 minutes,
  3. re-chain and re-sign every record with the ledger's real key, so every seal and every
     ledger signature checks again,
  4. replace the checkpoints with freshly signed ones, and put the guard back.

The ledger's signatures can't catch this, because the attacker holds the key. What still does:

  * the outside witness: it kept its own copy of the old seal, and the new history doesn't
    contain it (verdictlog verify --witness ...). It also keeps the log's own signed
    checkpoints as proof the log changed its story;
  * the running server's self-check: it remembers what it saw (until someone restarts it);
  * with --mode edit, the doctor's own signature, which nobody else can re-create;
  * receipts kept by the systems that sent the records (verdictlog verify-receipts).

    python insider_rewrite.py                    # erase a case (demo data in ./verdictlog-demo)
    python insider_rewrite.py --mode edit        # edit a signed review instead
    python insider_rewrite.py --undo             # put everything back exactly as it was

Only for the demo's own throwaway database. Leave the demo running while you try it.
"""

import argparse
import hashlib
import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

from verdictlog import merkle
from verdictlog.canonical import canonical_bytes
from verdictlog.guard import install_sql, remove_sql
from verdictlog.keys import KeyRing

p = argparse.ArgumentParser()
p.add_argument("--dir", default="verdictlog-demo", help="the demo's data folder")
p.add_argument("--stream", default="ca-imr-cases")
p.add_argument(
    "--mode",
    choices=["erase", "edit"],
    default="erase",
    help="erase a case no clinician reviewed (default), or edit a signed short review",
)
p.add_argument("--undo", action="store_true", help="restore the original records and checkpoints")
a = p.parse_args()

db = Path(a.dir) / "demo.db"
backup = Path(a.dir) / "insider-rewrite-backup.json"
if not db.exists():
    sys.exit(f"no demo database at {db}; run `verdictlog demo` first, or pass --dir")
if (Path(a.dir) / "insider-edit-backup.json").exists():
    sys.exit("insider_edit.py's change is still in place; run `python insider_edit.py --undo` first")
con = sqlite3.connect(db)
con.row_factory = sqlite3.Row


def run(statements):
    for stmt in statements:
        con.execute(stmt)


def rows(sql, *args):
    return [dict(r) for r in con.execute(sql, args).fetchall()]


def insert(table, row):
    cols = list(row)
    con.execute(
        f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",  # noqa: S608 - names come from this script
        [row[c] for c in cols],
    )


stream = rows(
    "SELECT s.id, s.name, s.head_seq, s.head_hash, o.slug FROM streams s JOIN orgs o ON o.id = s.org_id "
    "WHERE s.name = ?",
    a.stream,
)
if not stream:
    sys.exit(f"no stream called {a.stream}")
stream = stream[0]
sid = stream["id"]


def wipe_stream():
    cps = [r["id"] for r in rows("SELECT id FROM checkpoints WHERE stream_id = ?", sid)]
    for cid in cps:
        con.execute("DELETE FROM cosignatures WHERE checkpoint_id = ?", (cid,))
        con.execute("DELETE FROM timestamps WHERE checkpoint_id = ?", (cid,))
    con.execute("DELETE FROM checkpoints WHERE stream_id = ?", (sid,))
    con.execute("DELETE FROM merkle_nodes WHERE stream_id = ?", (sid,))
    con.execute("DELETE FROM records WHERE stream_id = ?", (sid,))


if a.undo:
    if not backup.exists():
        sys.exit("nothing to undo")
    saved = json.loads(backup.read_text(encoding="utf-8"))
    run(remove_sql("sqlite"))
    wipe_stream()
    for table in ("records", "merkle_nodes", "checkpoints", "cosignatures", "timestamps"):
        for row in saved.get(table, []):
            insert(table, row)
    con.execute(
        "UPDATE streams SET head_seq = ?, head_hash = ? WHERE id = ?",
        (saved["head_seq"], saved["head_hash"], sid),
    )
    run(install_sql("sqlite"))
    con.commit()
    backup.unlink()
    print(
        f"Restored all {len(saved['records'])} records and {len(saved['checkpoints'])} checkpoints exactly as they were."
    )
    print(
        "The checker passes again, and the server's self-check reports the log as restored within ~20 seconds."
    )
    print("(The witness keeps the proof it collected of the rewrite: that is the point of a witness.)")
    sys.exit(0)

if backup.exists():
    sys.exit("already rewritten; run with --undo first")

records = rows("SELECT * FROM records WHERE stream_id = ? ORDER BY seq", sid)
nodes = rows("SELECT * FROM merkle_nodes WHERE stream_id = ? ORDER BY level, idx", sid)
checkpoints = rows("SELECT * FROM checkpoints WHERE stream_id = ? ORDER BY tree_size", sid)
cosignatures = rows(
    "SELECT c.* FROM cosignatures c JOIN checkpoints k ON k.id = c.checkpoint_id WHERE k.stream_id = ?", sid
)
stamps = rows(
    "SELECT t.* FROM timestamps t JOIN checkpoints k ON k.id = t.checkpoint_id WHERE k.stream_id = ?", sid
)
events = [json.loads(r["entry_json"])["event"] for r in records]

# ---- choose what to falsify ----
if a.mode == "erase":
    by_case = {}
    for ev in events:
        by_case.setdefault(ev["subject"], []).append(ev)
    target = next(
        (
            case
            for case, evs in by_case.items()
            if any(
                e["type"] == "decision.finalized"
                and e.get("outcome") == "deny"
                and e["actor"]["type"] != "human"
                for e in evs
            )
            and not any(e["type"] == "decision.reviewed" for e in evs)
        ),
        None,
    )
    if not target:
        sys.exit("no denial without a clinician found to erase")
    keep = [i for i, ev in enumerate(events) if ev["subject"] != target]
    what = (
        f"Erased case {target}: a denial no clinician ever reviewed ({len(events) - len(keep)} records gone, "
        f"{len(records)} -> {len(keep)} records)."
    )
else:
    hit = next(
        (
            i
            for i, ev in enumerate(events)
            if ev["type"] == "decision.reviewed"
            and isinstance(ev.get("duration_ms"), int)
            and ev["duration_ms"] < 60_000
        ),
        None,
    )
    if hit is None:
        sys.exit("no short review found to edit")
    old = events[hit]["duration_ms"]
    events[hit]["duration_ms"] = 360_000
    keep = list(range(len(events)))
    what = (
        f"Edited record #{hit + 1} (case {events[hit]['subject']}): the doctor's review time "
        f"{old // 1000} seconds -> 6 minutes."
    )

# ---- re-chain and re-sign everything with the ledger's own key ----
keys = KeyRing(Path(a.dir) / "keys")
prev, new_rows, leaves = "0" * 64, [], []
for n, i in enumerate(keep, start=1):
    old_row, ev = records[i], events[i]
    entry = {
        "v": 1,
        "org": stream["slug"],
        "stream": stream["name"],
        "seq": n,
        "received_at": json.loads(old_row["entry_json"])["received_at"],
        "prev_hash": prev,
        "key_id": keys.active.key_id,
        "event": ev,
    }
    data = canonical_bytes(entry)
    h = hashlib.sha256(data).hexdigest()
    kid, sig = keys.sign(bytes.fromhex(h))
    leaf = merkle.leaf_hash(data)
    leaves.append(leaf)
    new_rows.append(
        {
            "stream_id": sid,
            "seq": n,
            "subject": ev["subject"],
            "event_type": ev["type"],
            "received_at": old_row["received_at"],
            "idempotency_key": old_row["idempotency_key"],
            "request_digest": hashlib.sha256(canonical_bytes(ev)).hexdigest(),
            "entry_json": data.decode("utf-8"),
            "entry_hash": h,
            "leaf_hash": leaf.hex(),
            "key_id": kid,
            "signature": sig,
        }
    )
    prev = h

origin = json.loads(checkpoints[-1]["body_json"])["log_origin"] if checkpoints else "verdictlog-demo"
now = datetime.now(timezone.utc).replace(tzinfo=None)
body = {
    "v": 1,
    "kind": "checkpoint",
    "log_origin": origin,
    "org": stream["slug"],
    "stream": stream["name"],
    "tree_size": len(new_rows),
    "root_hash": merkle.root(leaves).hex(),
    "chain_head": prev,
    "issued_at": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
    "key_id": keys.active.key_id,
}
cp_data = canonical_bytes(body)
cp_kid, cp_sig = keys.sign(hashlib.sha256(cp_data).digest())

backup.write_text(
    json.dumps(
        {
            "head_seq": stream["head_seq"],
            "head_hash": stream["head_hash"],
            "records": records,
            "merkle_nodes": nodes,
            "checkpoints": checkpoints,
            "cosignatures": cosignatures,
            "timestamps": stamps,
        }
    ),
    encoding="utf-8",
)
try:
    con.execute("UPDATE records SET subject = subject WHERE stream_id = ? AND seq = 1", (sid,))
    guard_note = "The database guard didn't stop this (it is missing)."
except sqlite3.DatabaseError as e:
    guard_note = (
        f"The database refused the first attempt ({e}), so the insider dropped the guard as its owner can."
    )
run(remove_sql("sqlite"))
wipe_stream()
for row in new_rows:
    insert("records", row)
for level, idx, h in merkle.perfect_nodes(leaves):  # the server's stored tree, rebuilt to match
    insert("merkle_nodes", {"stream_id": sid, "level": level, "idx": idx, "hash": h.hex()})
insert(
    "checkpoints",
    {
        "stream_id": sid,
        "tree_size": len(new_rows),
        "body_json": cp_data.decode("utf-8"),
        "root_hash": body["root_hash"],
        "key_id": cp_kid,
        "signature": cp_sig,
        "issued_at": now.strftime("%Y-%m-%d %H:%M:%S.%f"),
        "witness_status": "none",
    },
)
con.execute("UPDATE streams SET head_seq = ?, head_hash = ? WHERE id = ?", (len(new_rows), prev, sid))
run(install_sql("sqlite"))  # cover the tracks
con.commit()

print(what)
print(guard_note)
print(
    f"Re-chained and re-signed all {len(new_rows)} records with the ledger's real key, replaced "
    f"{len(checkpoints)} checkpoints with one freshly signed one, and put the guard back.\n"
)
print("Now see what catches it (use your demo's port, key and witness):")
print("  1. verdictlog verify --base ... --stream", a.stream, "--api-key ...")
print(
    "       -> passes on records"
    + (
        " but FAILS on the doctor's signature (only she could re-sign it)"
        if a.mode == "edit"
        else ": every seal and ledger signature checks"
    )
)
print("  2. the same command with  --witness http://localhost:<witness port> --min-cosignatures 1")
print("       -> FAILS: the witness's copy of the old seal isn't in the new history")
print("  3. the demo's own window: within ~20 s the self-check prints an INTEGRITY ALARM")
print("       (it remembers what it saw; restarting the server would make it forget, the witness never does)")
print(
    "\nPut everything back with:  python insider_rewrite.py --undo"
    + (f" --dir {a.dir}" if a.dir != "verdictlog-demo" else "")
)
