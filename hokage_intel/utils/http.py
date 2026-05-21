"""
HTTP client with per-tool rate limiting and caching.

Used by all 15 enrichment backends + recon hub tools.
"""
from __future__ import annotations

import asyncio
import json
import time
from collections import deque
from typing import Any

import httpx

from ..config import (
    DEFAULT_CACHE_TTL,
    DEFAULT_TIMEOUT,
    RATE_LIMITS,
    USER_AGENT,
)
from ..db import get_db, transaction
from .timing import now_iso, sha256_id


# --- Rate limiter -----------------------------------------------------

class _ToolRateLimiter:
    """Token-bucket-ish: max N requests per 60s window per tool."""

    def __init__(self) -> None:
        self._buckets: dict[str, deque[float]] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    async def acquire(self, tool: str) -> None:
        rate = RATE_LIMITS.get(tool, 30)
        if tool not in self._locks:
            self._locks[tool] = asyncio.Lock()
            self._buckets[tool] = deque()

        async with self._locks[tool]:
            now = time.monotonic()
            bucket = self._buckets[tool]
            # Drop entries older than 60s
            while bucket and now - bucket[0] > 60.0:
                bucket.popleft()
            if len(bucket) >= rate:
                # Wait just long enough to free a slot
                wait_for = 60.0 - (now - bucket[0]) + 0.05
                await asyncio.sleep(max(wait_for, 0.05))
                # After waiting, drain again
                now = time.monotonic()
                while bucket and now - bucket[0] > 60.0:
                    bucket.popleft()
            bucket.append(time.monotonic())


_rate_limiter = _ToolRateLimiter()


# --- Cache ------------------------------------------------------------

def _cache_key(tool: str, ioc_type: str, ioc_value: str) -> str:
    return sha256_id("cache", tool, ioc_type, ioc_value.lower())


def cache_get(tool: str, ioc_type: str, ioc_value: str) -> dict | None:
    """Return cached enrichment if still valid, else None."""
    conn = get_db()
    cache_id = _cache_key(tool, ioc_type, ioc_value)
    row = conn.execute(
        "SELECT result, cached_at, ttl_seconds FROM enrichment_cache WHERE id = ?",
        (cache_id,),
    ).fetchone()
    if not row:
        return None

    from datetime import datetime, timezone
    try:
        cached = datetime.fromisoformat(row["cached_at"])
        age = (datetime.now(timezone.utc) - cached).total_seconds()
        if age > row["ttl_seconds"]:
            return None
    except Exception:
        return None

    try:
        return json.loads(row["result"])
    except Exception:
        return None


def cache_set(
    tool: str, ioc_type: str, ioc_value: str, result: dict, ttl: int | None = None
) -> None:
    if ttl is None:
        ttl = DEFAULT_CACHE_TTL.get(tool, 21_600)
    cache_id = _cache_key(tool, ioc_type, ioc_value)
    payload = json.dumps(result, default=str)
    with transaction() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO enrichment_cache
              (id, tool, ioc_type, ioc_value, result, cached_at, ttl_seconds, layer_used)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'api')
            """,
            (cache_id, tool, ioc_type, ioc_value, payload, now_iso(), ttl),
        )


# --- HTTP client ------------------------------------------------------

_client: httpx.AsyncClient | None = None


def get_client() -> httpx.AsyncClient:
    global _client
    if _client is None:
        _client = httpx.AsyncClient(
            timeout=DEFAULT_TIMEOUT,
            headers={"User-Agent": USER_AGENT},
            follow_redirects=True,
        )
    return _client


async def close_client() -> None:
    global _client
    if _client is not None:
        await _client.aclose()
        _client = None


async def http_get(
    tool: str,
    url: str,
    *,
    headers: dict | None = None,
    params: dict | None = None,
    timeout: float | None = None,
) -> httpx.Response | None:
    """Rate-limited HTTP GET. Returns None on timeout / connection error."""
    await _rate_limiter.acquire(tool)
    client = get_client()
    try:
        return await client.get(
            url,
            headers=headers or {},
            params=params or {},
            timeout=timeout or DEFAULT_TIMEOUT,
        )
    except (httpx.TimeoutException, httpx.HTTPError):
        return None


async def http_post(
    tool: str,
    url: str,
    *,
    headers: dict | None = None,
    data: Any = None,
    json_body: Any = None,
    timeout: float | None = None,
) -> httpx.Response | None:
    await _rate_limiter.acquire(tool)
    client = get_client()
    try:
        return await client.post(
            url,
            headers=headers or {},
            data=data,
            json=json_body,
            timeout=timeout or DEFAULT_TIMEOUT,
        )
    except (httpx.TimeoutException, httpx.HTTPError):
        return None
