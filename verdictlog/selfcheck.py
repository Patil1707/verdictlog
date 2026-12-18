"""Self-check alarm: the ledger re-verifies its own history and raises an alert when it breaks.

Every interval, for every stream, it checks what the independent verifier
checks (hashes, chain links, leaf hashes, signatures, the latest checkpoint's
signature and Merkle root), plus two things only a running server can check:

* the stream's head (size and last hash) still matches its records, so records
  deleted or added behind Verdictlog's back show;
* the log still extends what this server saw at its previous check, so a log
  that shrank, or whose history was rewritten and re-signed, shows as long as
  this process kept running. (A restart forgets that; the outside witness
  doesn't.)

When a stream fails, or recovers, it logs at CRITICAL (or WARNING) and, if
configured, POSTs a JSON alert to a webhook, signed with HMAC-SHA256 in
X-Verdictlog-Signature when a secret is set.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import threading
from datetime import datetime, timezone

import httpx
from sqlalchemy import select

from . import merkle
from .canonical import canonical_bytes
from .keys import KeyRing, verify
from .models import Checkpoint, Org, Record, Stream

log = logging.getLogger("verdictlog.selfcheck")
GENESIS = "0" * 64


def verify_stream_records(records, keys: KeyRing) -> tuple[bool, int, str | None]:
    """Hash, chain link, leaf hash and ledger signature of every stored record, in order."""
    prev = GENESIS
    for i, r in enumerate(records, start=1):
        entry = json.loads(r.entry_json)
        if entry.get("seq") != i or r.seq != i:
            return False, i - 1, f"record {i}: sequence gap"
        if entry.get("prev_hash") != prev:
            return False, i - 1, f"record {i}: chain link broken"
        data = canonical_bytes(entry)
        h = hashlib.sha256(data).hexdigest()
        if h != r.entry_hash:
            return False, i - 1, f"record {i}: content does not match its hash"
        if merkle.leaf_hash(data).hex() != r.leaf_hash:
            return False, i - 1, f"record {i}: leaf hash does not match its content"
        pub = keys.public_hex(r.key_id)
        if not pub or not verify(pub, bytes.fromhex(h), r.signature):
            return False, i - 1, f"record {i}: signature invalid"
        prev = h
    return True, len(records), None


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class SelfChecker:
    def __init__(
        self,
        session_factory,
        keys: KeyRing,
        interval: int = 300,
        webhook_url: str = "",
        # An empty secret means webhooks are off, not a built-in password.
        webhook_secret: str = "",  # nosec B107
        log_origin: str = "localhost",
        http: httpx.Client | None = None,
    ):
        self.session_factory, self.keys, self.interval = session_factory, keys, interval
        self.webhook_url, self.webhook_secret, self.log_origin = webhook_url, webhook_secret, log_origin
        self.http = http
        self.seen: dict[int, tuple[int, str]] = {}  # stream id -> (size, root) at the last good check
        self.status: dict[int, dict] = {}  # stream id -> latest result
        self.lock = threading.Lock()

    # ---------- checking ----------
    def check_stream(self, s, org: Org, st: Stream) -> dict:
        # Read the head and the latest checkpoint before the records: anything committed before these
        # reads must still be among the records read after them, even with writers running.
        head_seq, head_hash = s.execute(
            select(Stream.head_seq, Stream.head_hash).where(Stream.id == st.id)
        ).one()
        cp = s.scalars(
            select(Checkpoint)
            .where(Checkpoint.stream_id == st.id)
            .order_by(Checkpoint.tree_size.desc())
            .limit(1)
        ).first()
        rows = list(s.scalars(select(Record).where(Record.stream_id == st.id).order_by(Record.seq)))
        result = {
            "org": org.slug,
            "stream": st.name,
            "checked_at": _now(),
            "records": len(rows),
            "checkpoint_size": cp.tree_size if cp else None,
            "status": "ok",
            "error": None,
        }
        ok, _n, err = verify_stream_records(rows, self.keys)
        if ok:
            err = self._extra_checks(st, rows, head_seq, head_hash, cp)
        if err:
            result.update(status="failed", error=err)
        else:
            result["_seen"] = (len(rows), merkle.root([bytes.fromhex(r.leaf_hash) for r in rows]).hex())
        return result

    def _extra_checks(self, st: Stream, rows: list, head_seq: int, head_hash: str, cp) -> str | None:
        if len(rows) < head_seq or (head_seq and rows[head_seq - 1].entry_hash != head_hash):
            return (
                f"the stream's head says {head_seq} records ending in {head_hash[:16]}..., but the stored "
                f"records don't match it (records removed or changed outside Verdictlog)"
            )
        leaves = [bytes.fromhex(r.leaf_hash) for r in rows]
        if cp is not None:
            body = json.loads(cp.body_json)
            pub = self.keys.public_hex(cp.key_id)
            if (
                body.get("kind") != "checkpoint"
                or body.get("tree_size") != cp.tree_size
                or not pub
                or not verify(pub, hashlib.sha256(canonical_bytes(body)).digest(), cp.signature)
            ):
                return f"checkpoint at size {cp.tree_size}: signature invalid"
            if cp.tree_size > len(rows):
                return f"checkpoint covers {cp.tree_size} records but only {len(rows)} are stored (records removed)"
            if merkle.root(leaves[: cp.tree_size]).hex() != body.get("root_hash") or rows[
                cp.tree_size - 1
            ].entry_hash != body.get("chain_head"):
                return f"records no longer match the checkpoint at size {cp.tree_size} (history changed)"
        prev = self.seen.get(st.id)
        if prev:
            size, root = prev
            if len(rows) < size:
                return f"the log shrank from {size} to {len(rows)} records since the last self-check"
            if merkle.root(leaves[:size]).hex() != root:
                return (
                    f"the first {size} records changed since the last self-check, though every signature "
                    "still checks: history was rewritten and re-signed with the ledger's key"
                )
        return None

    def run(self, org_id: int | None = None) -> list[dict]:
        """Check every stream (or one org's). Alerts on status changes. Returns the results."""
        results = []
        with self.lock, self.session_factory() as s:
            q = select(Stream) if org_id is None else select(Stream).where(Stream.org_id == org_id)
            for st in s.scalars(q).all():
                org = s.get(Org, st.org_id)
                try:
                    res = self.check_stream(s, org, st)
                except Exception as e:
                    log.exception("self-check of %s/%s could not run", org.slug, st.name)
                    res = {
                        "org": org.slug,
                        "stream": st.name,
                        "checked_at": _now(),
                        "records": None,
                        "checkpoint_size": None,
                        "status": "failed",
                        "error": f"check could not run: {type(e).__name__}",
                    }
                before = self.status.get(st.id, {}).get("status")
                seen = res.pop("_seen", None)
                if seen:
                    self.seen[st.id] = seen
                self.status[st.id] = res
                if res["status"] != before and (res["status"] == "failed" or before == "failed"):
                    self._alert(res)
                results.append(res)
        return results

    # ---------- reporting ----------
    def overall(self) -> str:
        states = {r["status"] for r in self.status.values()}
        return "failed" if "failed" in states else ("ok" if states else "unchecked")

    def for_org(self, slug: str) -> list[dict]:
        return [r for r in self.status.values() if r["org"] == slug]

    def _alert(self, res: dict) -> None:
        failed = res["status"] == "failed"
        where = f"{res['org']}/{res['stream']}"
        if failed:
            log.critical("INTEGRITY ALARM: %s failed its self-check: %s", where, res["error"])
        else:
            log.warning("integrity restored: %s passes its self-check again", where)
        if not self.webhook_url:
            return
        payload = {
            "event": "integrity.failed" if failed else "integrity.restored",
            "log_origin": self.log_origin,
            "org": res["org"],
            "stream": res["stream"],
            "error": res["error"],
            "detected_at": res["checked_at"],
            "text": (
                f"Verdictlog integrity alarm: {where} failed its self-check: {res['error']}"
                if failed
                else f"Verdictlog: {where} passes its self-check again"
            ),
        }
        body = json.dumps(payload, separators=(",", ":")).encode()
        headers = {"Content-Type": "application/json"}
        if self.webhook_secret:
            mac = hmac.new(self.webhook_secret.encode(), body, hashlib.sha256).hexdigest()
            headers["X-Verdictlog-Signature"] = f"sha256={mac}"
        try:
            client = self.http or httpx.Client(timeout=5)
            r = client.post(self.webhook_url, content=body, headers=headers)
            if r.status_code >= 300:
                log.error("alert webhook answered %s", r.status_code)
        except Exception as e:  # noqa: BLE001 - alerting must never take the server down
            log.error("alert webhook failed: %s: %s", type(e).__name__, e)
