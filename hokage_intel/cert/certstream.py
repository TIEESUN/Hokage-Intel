"""
CertStream WebSocket consumer.

Connects to wss://certstream.calidog.io/ — the public CertStream relay that
mirrors all newly-issued certificates from public CT logs in real time.

This is OPT-IN. Default = off. The user enables it via the Cert page,
because:
  - it's a constant network connection
  - it produces tens of thousands of events per day
  - we filter aggressively (suspicious-keyword match) before storing

When enabled, only certs whose SAN list matches a configured keyword list
get inserted into ct_certificates. Default keyword list is empty — user
adds their brand names / target domains to monitor.
"""
from __future__ import annotations

import asyncio
import json
import logging
from typing import Iterable

from ..db import get_db, transaction
from ..utils.timing import now_iso, sha256_id

log = logging.getLogger(__name__)


_CERTSTREAM_URL = "wss://certstream.calidog.io/"
_running = False
_task: asyncio.Task | None = None


def is_running() -> bool:
    return _running and _task is not None and not _task.done()


def _get_watch_keywords() -> list[str]:
    conn = get_db()
    row = conn.execute(
        "SELECT value FROM settings WHERE key = 'certstream_keywords'"
    ).fetchone()
    if not row or not row["value"]:
        return []
    raw = row["value"]
    return [k.strip().lower() for k in raw.split(",") if k.strip()]


def _matches(sans: list[str], keywords: list[str]) -> str | None:
    """Return the first matching keyword, or None."""
    if not keywords:
        return None
    for san in sans:
        sl = san.lower()
        for kw in keywords:
            if kw in sl:
                return kw
    return None


async def _consume_loop() -> None:
    global _running
    try:
        import websockets
    except ImportError:
        log.error("websockets not installed; CertStream disabled.")
        _running = False
        return

    backoff = 1.0
    while _running:
        try:
            log.info("[certstream] connecting to %s", _CERTSTREAM_URL)
            async with websockets.connect(
                _CERTSTREAM_URL,
                ping_interval=30,
                close_timeout=5,
                max_size=2_000_000,
            ) as ws:
                backoff = 1.0
                async for raw in ws:
                    if not _running:
                        break
                    await _handle_message(raw)
        except asyncio.CancelledError:
            break
        except Exception as e:
            log.warning("[certstream] disconnected: %s; reconnecting in %ss",
                        e, backoff)
            await asyncio.sleep(backoff)
            backoff = min(60.0, backoff * 2)


async def _handle_message(raw: str) -> None:
    try:
        msg = json.loads(raw)
    except Exception:
        return
    if msg.get("message_type") != "certificate_update":
        return
    data = msg.get("data") or {}
    leaf = data.get("leaf_cert") or {}
    sans = leaf.get("all_domains") or []
    if not sans:
        return

    keywords = _get_watch_keywords()
    matched = _matches(sans, keywords)
    if not matched:
        return  # not interesting

    issuer = (leaf.get("issuer") or {}).get("CN") or ""
    not_before = leaf.get("not_before")
    if isinstance(not_before, (int, float)):
        from datetime import datetime, timezone
        not_before = datetime.fromtimestamp(not_before, timezone.utc).isoformat()

    primary = sans[0]
    cert_id = sha256_id("ct", primary, issuer, str(not_before))[:32]

    try:
        with transaction() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO ct_certificates
                  (id, domain, sans, ca, issued_at, asn, country,
                   urlhaus_status, cluster_id)
                VALUES (?, ?, ?, ?, ?, NULL, NULL, NULL, ?)
                """,
                (
                    cert_id, primary,
                    json.dumps(sans[:50]),
                    issuer,
                    not_before or now_iso(),
                    f"kw:{matched}",
                ),
            )
    except Exception as e:
        log.warning("[certstream] insert failed: %s", e)


async def start() -> dict:
    global _running, _task
    if is_running():
        return {"ok": True, "already_running": True}
    keywords = _get_watch_keywords()
    if not keywords:
        return {
            "ok": False,
            "error": "No watch keywords set. Add some in Cert → Settings first.",
        }
    _running = True
    _task = asyncio.create_task(_consume_loop())
    return {"ok": True, "started": True, "keywords": keywords}


async def stop() -> dict:
    global _running, _task
    _running = False
    if _task:
        _task.cancel()
        try:
            await _task
        except (asyncio.CancelledError, Exception):
            pass
        _task = None
    return {"ok": True, "stopped": True}
