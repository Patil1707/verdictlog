"""Verdictlog Python client.

    from verdictlog.client import Verdictlog, Fingerprinter

    fp = Fingerprinter(secret=os.environ["VL_FINGERPRINT_SECRET"])   # never leaves your systems
    pl = Verdictlog(api_key=os.environ["VL_API_KEY"], base_url="https://ledger.example.com")
    pl.log("prior-auth", {
        "type": "decision.proposed", "subject": "case-8812",
        "actor": {"type": "ai", "id": "pa-agent", "model": "pa-model", "model_version": "2.4"},
        "outcome": "deny", "policy": {"id": "LS-MRI", "version": "3"}, "confidence": "0.88",
        "evidence": {"clinical_inputs": fp.digest(chart_text, purpose="clinical_inputs")},
    })

Fingerprints are HMAC-SHA256 with a secret you keep: they prove later that
specific inputs were used, without sending the inputs, and cannot be reversed
by guessing (unlike a plain hash of a name or date of birth).

Receipts: every write comes back signed by the ledger (its signature over
the exact record). Pass `receipts="receipts.jsonl"` and the client keeps each
one, a line per record. Later, `verdictlog verify-receipts` proves the log
still holds every record the ledger signed for you: a log rewritten after the
fact, even re-signed with the ledger's own key, can't match receipts you hold.

Pass a `purpose` for each kind of value (member_id, clinical_notes, ...).
Each purpose gets its own key, derived from your secret with HKDF-SHA256
(RFC 5869), so fingerprints of one kind can't be matched against another,
and a key handed over for one purpose reveals nothing about the others.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import threading
import time
import uuid
from pathlib import Path

import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_PURPOSE = re.compile(r"^[a-z0-9_.-]{1,40}$")


class Fingerprinter:
    def __init__(self, secret: str | bytes):
        if isinstance(secret, str):
            secret = secret.encode("utf-8")
        if len(secret) < 32:
            raise ValueError("use a secret of at least 32 bytes")
        self._secret = secret
        self._keys: dict[str, bytes] = {}

    def key_for(self, purpose: str) -> bytes:
        """The 32-byte HMAC key for one purpose: HKDF-SHA256(secret, info="verdictlog/fingerprint/v1/<purpose>")."""
        if not _PURPOSE.match(purpose or ""):
            raise ValueError("purpose must be 1-40 chars of a-z 0-9 _ . -")
        if purpose not in self._keys:
            self._keys[purpose] = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=None,
                info=b"verdictlog/fingerprint/v1/" + purpose.encode(),
            ).derive(self._secret)
        return self._keys[purpose]

    def digest(self, value, purpose: str | None = None) -> str:
        """HMAC-SHA256 fingerprint. With a purpose (recommended) the key is derived for that
        purpose; without one the secret is used directly, as in 0.1."""
        data = (
            value
            if isinstance(value, bytes)
            else (
                value.encode("utf-8")
                if isinstance(value, str)
                else json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
            )
        )
        key = self._secret if purpose is None else self.key_for(purpose)
        return hmac.new(key, data, hashlib.sha256).hexdigest()


class VerdictlogError(Exception):
    def __init__(self, status: int, detail):
        super().__init__(f"{status}: {detail}")
        self.status, self.detail = status, detail


class Verdictlog:
    def __init__(
        self,
        api_key: str,
        base_url: str,
        timeout: float = 10.0,
        retries: int = 3,
        transport: httpx.BaseTransport | None = None,
        receipts: str | Path | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        self._http = httpx.Client(
            base_url=self.base_url,
            timeout=timeout,
            transport=transport,
            headers={"Authorization": f"Bearer {api_key}"},
        )
        self.retries = retries
        self.receipts = Path(receipts) if receipts else None
        self._receipt_lock = threading.Lock()

    def _keep_receipts(self, records: list[dict]) -> None:
        """Append each ledger-signed record to the receipts file (JSON Lines), if one is set."""
        if not self.receipts:
            return
        lines = "".join(
            json.dumps(
                {
                    "v": 1,
                    "kind": "receipt",
                    "base_url": self.base_url,
                    "record": {k: r[k] for k in ("entry", "entry_hash", "leaf_hash", "key_id", "signature")},
                },
                separators=(",", ":"),
                ensure_ascii=False,
            )
            + "\n"
            for r in records
        )
        with self._receipt_lock, open(self.receipts, "a", encoding="utf-8") as f:
            f.write(lines)

    def _request(self, method: str, path: str, **kw):
        last: Exception | None = None
        for attempt in range(self.retries + 1):
            try:
                r = self._http.request(method, path, **kw)
            except httpx.TransportError as e:
                last = e
            else:
                if (r.status_code < 500 and r.status_code not in (409, 429)) or attempt == self.retries:
                    if r.status_code >= 400:
                        try:
                            detail = r.json().get("detail")
                        except ValueError:
                            detail = r.text
                        raise VerdictlogError(r.status_code, detail)
                    return r.json()
                last = VerdictlogError(r.status_code, r.text)
            time.sleep(min(2**attempt * 0.25, 4))
        raise last  # type: ignore[misc]

    def streams(self) -> list[dict]:
        """The streams this key's organization has."""
        return self._request("GET", "/v1/streams")["streams"]

    def create_stream(self, name: str, profile: str = "generic.v1", exist_ok: bool = True) -> dict:
        """Create a stream (needs the streams:admin scope). With exist_ok, an existing one is returned."""
        for st in self.streams():
            if st["name"] == name:
                if exist_ok:
                    return st
                raise VerdictlogError(409, "stream already exists")
        return self._request("POST", "/v1/streams", json={"name": name, "profile": profile})

    def log(self, stream: str, event: dict, idempotency_key: str | None = None) -> dict:
        """Append one event. Retries are safe: the same idempotency key is reused."""
        key = idempotency_key or uuid.uuid4().hex
        rec = self._request(
            "POST", f"/v1/streams/{stream}/events", json=event, headers={"Idempotency-Key": key}
        )
        self._keep_receipts([rec])
        return rec

    def prepare(self, stream: str, event: dict) -> dict:
        """Validate without recording. Returns {"event": as stored, "challenge": passkey challenge, ...}."""
        return self._request("POST", f"/v1/streams/{stream}/events/prepare", json=event)

    def log_batch(self, stream: str, events: list[dict]) -> list[dict]:
        items = [{"event": e, "idempotency_key": uuid.uuid4().hex} for e in events]
        recs = self._request("POST", f"/v1/streams/{stream}/events/batch", json={"events": items})["records"]
        self._keep_receipts(recs)
        return recs

    def records(self, stream: str) -> list[dict]:
        out, after = [], 0
        while True:
            page = self._request("GET", f"/v1/streams/{stream}/records", params={"after": after})
            out += page["records"]
            if not page["next_after"]:
                return out
            after = page["next_after"]

    def checkpoint(self, stream: str) -> dict:
        return self._request("POST", f"/v1/streams/{stream}/checkpoints")

    def inclusion_proof(self, stream: str, seq: int, tree_size: int | None = None) -> dict:
        params = {"seq": seq} | ({"tree_size": tree_size} if tree_size else {})
        return self._request("GET", f"/v1/streams/{stream}/proofs/inclusion", params=params)

    def consistency_proof(self, stream: str, old: int, new: int) -> dict:
        return self._request(
            "GET", f"/v1/streams/{stream}/proofs/consistency", params={"old": old, "new": new}
        )

    def report(self, stream: str) -> dict:
        return self._request("GET", f"/v1/streams/{stream}/report")

    def public_keys(self) -> dict[str, str]:
        return {k["key_id"]: k["public_key"] for k in self._request("GET", "/v1/keys")["keys"]}

    def case_pack(self, stream: str, subject: str, *, with_proofs: bool = True) -> dict:
        """Portable evidence pack for one subject: timeline, findings and inclusion proofs."""
        from .export import fetch_case_pack

        return fetch_case_pack(self, stream, subject, with_proofs=with_proofs)
