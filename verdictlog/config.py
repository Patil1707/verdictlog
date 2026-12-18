from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    database_url: str = "sqlite:///./data/verdictlog.db"
    keys_dir: str = "./data/verdictlog_keys"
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
