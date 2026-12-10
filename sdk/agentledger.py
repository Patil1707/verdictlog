"""Minimal Agent Ledger client. Copy this one file into your agent project.

Requires: httpx  (pip install httpx)

    from agentledger import LedgerClient
    ledger = LedgerClient(api_key="al_...", base_url="https://your-ledger-host")
    ledger.log_decision("buy", "BTC-USD", notional_usd=500,
                        model="claude-opus-5-5", strategy_version="v1",
                        reasoning="Breakout above 20-day high")
    # ...then place the order with your broker.
"""
from __future__ import annotations

import hashlib
import time
import uuid

import httpx


class LedgerError(Exception):
    pass


class LedgerClient:
    def __init__(self, api_key: str, base_url: str = "http://localhost:8000",
                 timeout: float = 5.0, retries: int = 3):
        self.retries = retries
        self._client = httpx.Client(
            base_url=base_url.rstrip("/"), timeout=timeout,
            headers={"Authorization": f"Bearer {api_key}", "User-Agent": "agentledger-python/0.1"},
        )

    def log_decision(self, action: str, instrument: str | None = None, *,
                     quantity: float | None = None, notional_usd: float | None = None,
                     model: str, strategy_version: str, reasoning: str | None = None,
                     confidence: float | None = None, horizon: str | None = None,
                     prompt: str | None = None, prompt_hash: str | None = None) -> dict:
        """Log a decision BEFORE acting on it. Returns the signed record.

        Pass `prompt` to record only its SHA-256 (the prompt text is never sent).
        Retries reuse one idempotency key, so a retry can never log twice.
        """
        if prompt is not None and prompt_hash is None:
            prompt_hash = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
        body = {
            "action": action, "instrument": instrument, "quantity": quantity,
            "notional_usd": notional_usd, "model": model, "strategy_version": strategy_version,
            "reasoning": reasoning, "confidence": confidence, "horizon": horizon,
            "prompt_hash": prompt_hash,
        }
        body = {k: v for k, v in body.items() if v is not None}
        return self._post("/api/decisions", body, idempotency_key=str(uuid.uuid4()))

    def scorecard(self) -> dict:
        return self._request("GET", "/api/agent")

    def publish(self) -> dict:
        return self._post("/api/agent/publish", None)

    def _post(self, path: str, body: dict | None, idempotency_key: str | None = None) -> dict:
        headers = {"Idempotency-Key": idempotency_key} if idempotency_key else {}
        return self._request("POST", path, json=body, headers=headers)

    def _request(self, method: str, path: str, **kwargs) -> dict:
        last: Exception | str | None = None
        for attempt in range(self.retries):
            try:
                r = self._client.request(method, path, **kwargs)
            except httpx.TransportError as e:
                last = e
            else:
                if r.status_code < 400:
                    return r.json()
                if r.status_code < 500 and r.status_code != 429:
                    raise LedgerError(f"{r.status_code}: {r.text}")
                last = f"{r.status_code}: {r.text}"
            time.sleep(0.5 * 2 ** attempt)
        raise LedgerError(f"ledger unreachable after {self.retries} attempts: {last}")
