from __future__ import annotations

import os
from dataclasses import dataclass, fields
from pathlib import Path


def _load_dotenv(path: Path) -> None:
    """Minimal .env loader: KEY=VALUE lines, # comments. Real env vars win."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


@dataclass(frozen=True)
class Settings:
    database_url: str = "sqlite:///./data/ledger.db"
    signing_key_path: str = "./data/signing_key.pem"
    base_url: str = "http://localhost:8000"
    admin_token: str = ""
    commission_bps: float = 10.0
    half_spread_bps: float = 2.0
    slippage_bps: float = 5.0
    benchmark: str = "BTC-USD"
    default_capital: float = 10_000.0
    scoring_interval_seconds: int = 0
    badge_min_days: int = 30
    badge_min_decisions: int = 20

    @classmethod
    def from_env(cls, dotenv: str | Path = ".env") -> "Settings":
        _load_dotenv(Path(dotenv))
        values = {}
        for f in fields(cls):
            raw = os.environ.get(f"LEDGER_{f.name.upper()}")
            if raw is None or raw == "":
                continue
            default = f.default
            if isinstance(default, bool):
                values[f.name] = raw.lower() in ("1", "true", "yes")
            elif isinstance(default, int):
                values[f.name] = int(raw)
            elif isinstance(default, float):
                values[f.name] = float(raw)
            else:
                values[f.name] = raw
        settings = cls(**values)
        return settings

    @property
    def public_base_url(self) -> str:
        return self.base_url.rstrip("/")
