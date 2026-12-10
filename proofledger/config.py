from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    database_url: str = "sqlite:///./data/proofledger.db"
    keys_dir: str = "./data/proofledger_keys"
    checkpoint_interval_seconds: int = 60   # 0 disables the background checkpointer
    log_origin: str = "localhost"           # this deployment's public name; goes into every checkpoint
    witness_urls: tuple = ()                # outside witnesses that cosign checkpoints
    rate_limit_per_minute: int = 1200       # per API key
    max_batch: int = 500

    @classmethod
    def from_env(cls) -> "Settings":
        def get(name, default):
            return os.environ.get(f"PL_{name.upper()}", default)
        return cls(
            database_url=get("database_url", cls.database_url),
            keys_dir=get("keys_dir", cls.keys_dir),
            checkpoint_interval_seconds=int(get("checkpoint_interval_seconds", cls.checkpoint_interval_seconds)),
            log_origin=get("log_origin", cls.log_origin),
            witness_urls=tuple(u.strip().rstrip("/") for u in get("witness_urls", "").split(",") if u.strip()),
            rate_limit_per_minute=int(get("rate_limit_per_minute", cls.rate_limit_per_minute)),
            max_batch=int(get("max_batch", cls.max_batch)),
        )
