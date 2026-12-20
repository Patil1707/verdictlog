from __future__ import annotations

import json
import os
from dataclasses import dataclass


def _split(v: str) -> tuple:
    return tuple(x.strip() for x in v.split(",") if x.strip())


def _org_keys(v: str) -> tuple:
    if not v.strip():
        return ()
    d = json.loads(v)
    if not isinstance(d, dict) or not all(
        isinstance(k, str) and isinstance(u, list) and all(isinstance(x, str) for x in u)
        for k, u in d.items()
    ):
        raise ValueError('VL_ORG_SIGNING_KEYS: a JSON object like {"acme": ["awskms:///alias/acme"]}')
    return tuple((k, tuple(u)) for k, u in sorted(d.items()))


@dataclass(frozen=True)
class Settings:
    database_url: str = "sqlite:///./data/verdictlog.db"
    keys_dir: str = "./data/verdictlog_keys"
    org_signing_keys: tuple = ()  # ((org slug, (KMS key URIs...)), ...): per-customer signing keys
    signing_keys: tuple = ()  # KMS/HSM key URIs, oldest first (e.g. awskms:///alias/verdictlog); newest signs
    checkpoint_interval_seconds: int = 60  # 0 disables the background checkpointer
    checkpoint_delay_seconds: float = (
        2.0  # after new records, checkpoint (and ask witnesses) within this long
    )
    self_check_interval_seconds: int = (
        300  # re-verify every stream this often and alert on failure; 0 disables
    )
    alert_webhook_url: str = ""  # POSTed a JSON alert when a self-check fails or recovers
    alert_webhook_secret: str = ""  # if set, alerts carry X-Verdictlog-Signature: sha256=HMAC(body)
    log_origin: str = "localhost"  # this deployment's public name; goes into every checkpoint
    witness_urls: tuple = ()  # outside witnesses that cosign checkpoints
    timestamp_urls: tuple = ()  # RFC 3161 timestamp authorities that timestamp each checkpoint
    timestamp_roots: str = ""  # PEM file of the TSAs' root certificates; if set, tokens are fully verified
    witness_keys: tuple = ()  # pinned witness public keys (hex); empty: learn each witness's key from it
    cors_origins: tuple = ()  # web origins allowed to read (GET) with an API key, e.g. a hosted verify page; "*" for any
    rate_limit_per_minute: int = 1200  # per API key
    rate_limit_backend: str = "auto"  # memory | database | auto (database unless SQLite)
    max_batch: int = 500
    max_body_bytes: int = 2_000_000  # larger requests are refused with 413 before being read
    auto_migrate: bool = (
        True  # upgrade the database schema on start; set false to require `verdictlog db upgrade`
    )
    expose_docs: bool = True  # serve /docs and /openapi.json

    @classmethod
    def from_env(cls) -> Settings:
        def get(name, default):
            return os.environ.get(f"VL_{name.upper()}", default)

        return cls(
            database_url=get("database_url", cls.database_url),
            keys_dir=get("keys_dir", cls.keys_dir),
            signing_keys=_split(get("signing_keys", "")),
            org_signing_keys=_org_keys(get("org_signing_keys", "")),
            checkpoint_interval_seconds=int(
                get("checkpoint_interval_seconds", cls.checkpoint_interval_seconds)
            ),
            checkpoint_delay_seconds=float(get("checkpoint_delay_seconds", cls.checkpoint_delay_seconds)),
            self_check_interval_seconds=int(
                get("self_check_interval_seconds", cls.self_check_interval_seconds)
            ),
            alert_webhook_url=get("alert_webhook_url", cls.alert_webhook_url),
            alert_webhook_secret=get("alert_webhook_secret", cls.alert_webhook_secret),
            log_origin=get("log_origin", cls.log_origin),
            witness_urls=tuple(
                u.strip().rstrip("/") for u in get("witness_urls", "").split(",") if u.strip()
            ),
            timestamp_urls=_split(get("timestamp_urls", "")),
            timestamp_roots=get("timestamp_roots", cls.timestamp_roots),
            witness_keys=tuple(k.strip().lower() for k in get("witness_keys", "").split(",") if k.strip()),
            cors_origins=tuple(
                o.strip().rstrip("/") for o in get("cors_origins", "").split(",") if o.strip()
            ),
            rate_limit_per_minute=int(get("rate_limit_per_minute", cls.rate_limit_per_minute)),
            rate_limit_backend=get("rate_limit_backend", cls.rate_limit_backend),
            max_batch=int(get("max_batch", cls.max_batch)),
            max_body_bytes=int(get("max_body_bytes", cls.max_body_bytes)),
            auto_migrate=str(get("auto_migrate", "true")).strip().lower() not in ("0", "false", "no", "off"),
            expose_docs=str(get("expose_docs", "true")).strip().lower() not in ("0", "false", "no", "off"),
        )
