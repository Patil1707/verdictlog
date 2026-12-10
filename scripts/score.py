"""Run the scorer: fill pending decisions and update daily marks.

    python scripts/score.py            # once (schedule it every 5 minutes)
    python scripts/score.py --loop 300 # keep running
"""
from __future__ import annotations

import argparse
import logging
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy.orm import sessionmaker  # noqa: E402

from app.config import Settings  # noqa: E402
from app.db import Base, make_engine  # noqa: E402
from app.prices import CoinbasePrices  # noqa: E402
from app.scoring import run_scoring  # noqa: E402


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--loop", type=int, default=0, help="repeat every N seconds")
    args = p.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    settings = Settings.from_env()
    engine = make_engine(settings.database_url)
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(engine, expire_on_commit=False)
    provider = CoinbasePrices()
    while True:
        logging.info("scoring: %s", run_scoring(SessionLocal, provider, settings))
        if not args.loop:
            break
        time.sleep(args.loop)


if __name__ == "__main__":
    main()
