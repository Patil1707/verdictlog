"""ProofLedger Python client.

    from proofledger.client import ProofLedger, Fingerprinter

    fp = Fingerprinter(secret=os.environ["PL_FINGERPRINT_SECRET"])   # never leaves your systems
    pl = ProofLedger(api_key=os.environ["PL_API_KEY"], base_url="https://ledger.example.com")
    pl.log("prior-auth", {
        "type": "decision.proposed", "subject": "case-8812",
        "actor": {"type": "ai", "id": "pa-agent", "model": "pa-model", "model_version": "2.4"},
        "outcome": "deny", "policy": {"id": "LS-MRI", "version": "3"}, "confidence": "0.88",
        "evidence": {"clinical_inputs": fp.digest(chart_text)},
    })

Fingerprints are HMAC-SHA256 with a secret you keep: they prove later that
specific inputs were used, without sending the inputs, and cannot be reversed
by guessing (unlike a plain hash of a name or date of birth).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid

import httpx


class Fingerprinter:
    def __init__(self, secret: str | bytes):
        if isinstance(secret, str):
            secret = secret.encode("utf-8")
        if len(secret) < 32:
            raise ValueError("use a secret of at least 32 bytes")
        self._secret = secret

    def digest(self, value) -> str:
        data = value if isinstance(value, bytes) else (
            value.encode("utf-8") if isinstance(value, str)
            else json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        return hmac.new(self._secret, data, hashlib.sha256).hexdigest()


class ProofLedgerError(Exception):
    def __init__(self, status: int, detail):
        super().__init__(f"{status}: {detail}")
        self.status, self.detail = status, detail


class ProofLedger:
    def __init__(self, api_key: str, base_url: str, timeout: float = 10.0, retries: int = 3,
                 transport: httpx.BaseTransport | None = None):
        self._http = httpx.Client(base_url=base_url.rstrip("/"), timeout=timeout, transport=transport,
                                  headers={"Authorization": f"Bearer {api_key}"})
        self.retries = retries

    def _request(self, method: str, path: str, **kw):
        last = None
        for attempt in range(self.retries + 1):
            try:
                r = self._http.request(method, path, **kw)
            except httpx.TransportError as e:
                last = e
            else:
                if r.status_code < 500 and r.status_code not in (409, 429) or attempt == self.retries:
                    if r.status_code >= 400:
                        try:
                            detail = r.json().get("detail")
                        except ValueError:
                            detail = r.text
                        raise ProofLedgerError(r.status_code, detail)
                    return r.json()
                last = ProofLedgerError(r.status_code, r.text)
            time.sleep(min(2 ** attempt * 0.25, 4))
        raise last  # type: ignore[misc]

    def log(self, stream: str, event: dict, idempotency_key: str | None = None) -> dict:
        """Append one event. Retries are safe: the same idempotency key is reused."""
        key = idempotency_key or uuid.uuid4().hex
        return self._request("POST", f"/v1/streams/{stream}/events", json=event, headers={"Idempotency-Key": key})

    def log_batch(self, stream: str, events: list[dict]) -> list[dict]:
        items = [{"event": e, "idempotency_key": uuid.uuid4().hex} for e in events]
        return self._request("POST", f"/v1/streams/{stream}/events/batch", json={"events": items})["records"]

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
        return self._request("GET", f"/v1/streams/{stream}/proofs/consistency", params={"old": old, "new": new})

    def report(self, stream: str) -> dict:
        return self._request("GET", f"/v1/streams/{stream}/report")

    def public_keys(self) -> dict[str, str]:
        return {k["key_id"]: k["public_key"] for k in self._request("GET", "/v1/keys")["keys"]}
