from datetime import datetime, timezone


def utcnow() -> datetime:
    """Current UTC time as a naive datetime (the convention used throughout the DB)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)
