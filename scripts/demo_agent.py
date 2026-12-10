"""Toy agent for trying the ledger end to end. Not a real strategy.

    python scripts/demo_agent.py --key al_...            # against localhost
    python scripts/demo_agent.py --key al_... --base https://your-host

Each run: if the agent holds no BTC, it logs a $500 buy; otherwise it logs a
hold, and sells half every third run.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk"))

from agentledger import LedgerClient  # noqa: E402


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--key", required=True)
    p.add_argument("--base", default="http://localhost:8000")
    args = p.parse_args()
    ledger = LedgerClient(api_key=args.key, base_url=args.base)
    card = ledger.scorecard()
    held = card["trades"] > 0
    common = {"model": "demo-rule-bot", "strategy_version": "v0"}
    if not held:
        rec = ledger.log_decision("buy", "BTC-USD", notional_usd=500, reasoning="demo: open position", **common)
    elif card["decisions"] % 3 == 0:
        rec = ledger.log_decision("sell", "BTC-USD", quantity=0.0001, reasoning="demo: trim", **common)
    else:
        rec = ledger.log_decision("hold", reasoning="demo: no change", **common)
    print(f"logged #{rec['record']['seq']} {rec['record']['decision']['action']} hash={rec['hash'][:16]}...")


if __name__ == "__main__":
    main()
