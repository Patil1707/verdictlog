"""Play a dishonest insider: rewrite a record directly in the demo's database, then see it caught.

Finds a short "rubber stamp" review in the demo's ca-imr-cases stream and changes its review time
from seconds to 6 minutes, straight in the SQLite file, bypassing Verdictlog entirely. The database
refuses at first (its append-only guard), so the insider drops the guard, as a database owner can,
and edits anyway. Run the checker (or the console's Verify tab) afterwards: it reports the record
that no longer matches, and within ~20 seconds the demo's self-check prints an alarm.

For the smarter attack, re-signing everything with the ledger's own key, see insider_rewrite.py.

    python insider_edit.py                       # edit (demo data in ./verdictlog-demo)
    python insider_edit.py --undo                # put the original back
    python insider_edit.py --dir path/to/verdictlog-demo

Only for the demo's own throwaway database.
"""

import argparse
import json
import sqlite3
import sys
from pathlib import Path

from verdictlog.guard import install_sql, remove_sql

p = argparse.ArgumentParser()
p.add_argument("--dir", default="verdictlog-demo", help="the demo's data folder")
p.add_argument("--stream", default="ca-imr-cases")
p.add_argument("--undo", action="store_true", help="restore the original record")
a = p.parse_args()

db = Path(a.dir) / "demo.db"
backup = Path(a.dir) / "insider-edit-backup.json"
if not db.exists():
    sys.exit(f"no demo database at {db}; run `verdictlog demo` first, or pass --dir")
if (Path(a.dir) / "insider-rewrite-backup.json").exists():
    sys.exit("insider_rewrite.py's change is still in place; run `python insider_rewrite.py --undo` first")
con = sqlite3.connect(db)


def without_guard(fn):
    """Drop the append-only guard, run fn, put the guard back (what a database owner could do)."""
    for stmt in remove_sql("sqlite"):
        con.execute(stmt)
    fn()
    for stmt in install_sql("sqlite"):
        con.execute(stmt)
    con.commit()


if a.undo:
    if not backup.exists():
        sys.exit("nothing to undo")
    saved = json.loads(backup.read_text(encoding="utf-8"))
    without_guard(
        lambda: con.execute(
            "UPDATE records SET entry_json = ? WHERE id = ?", (saved["entry_json"], saved["id"])
        )
    )
    backup.unlink()
    print(f"Restored record #{saved['seq']}. The checker should pass again.")
    sys.exit(0)

if backup.exists():
    sys.exit("already edited; run with --undo first")
rows = con.execute(
    "SELECT r.id, r.seq, r.entry_json FROM records r JOIN streams s ON s.id = r.stream_id "
    "WHERE s.name = ? AND r.event_type = 'decision.reviewed' ORDER BY r.seq",
    (a.stream,),
).fetchall()
for rid, seq, entry_json in rows:
    entry = json.loads(entry_json)
    ev = entry.get("event", {})
    ms = ev.get("duration_ms")
    if isinstance(ms, int) and ms < 60_000:
        backup.write_text(json.dumps({"id": rid, "seq": seq, "entry_json": entry_json}), encoding="utf-8")
        ev["duration_ms"] = 360_000
        try:
            con.execute("UPDATE records SET entry_json = ? WHERE id = ?", (json.dumps(entry), rid))
            print("The database guard is missing, so the edit went straight in.")
        except sqlite3.DatabaseError as e:
            print(f"The database refused the edit: {e}")
            print("An insider who owns the database drops the guard and edits anyway...")
            without_guard(
                lambda entry=entry, rid=rid: con.execute(
                    "UPDATE records SET entry_json = ? WHERE id = ?", (json.dumps(entry), rid)
                )
            )
        con.commit()
        print(
            f"Edited record #{seq} (case {ev.get('subject')}): review time {ms // 1000} seconds -> 6 minutes."
        )
        print("Now run the checker or press Verify in the console. Undo with: python insider_edit.py --undo")
        break
else:
    sys.exit("no short review found to edit")
