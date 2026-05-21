"""Time + identifier helpers."""
from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone


def now_iso() -> str:
    """Current UTC time as ISO 8601 string."""
    return datetime.now(timezone.utc).isoformat()


def sha256_id(*parts: str) -> str:
    """Stable ID from string parts."""
    h = hashlib.sha256()
    for p in parts:
        h.update(p.encode("utf-8", errors="ignore"))
        h.update(b"\x00")
    return h.hexdigest()


def short_id() -> str:
    """Random short id (UUID4 hex, 32 chars)."""
    return uuid.uuid4().hex


def parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None
