"""
Telegram channel ingestion (optional).

Activates only when:
  - Telethon is installed (it is, by default)
  - The user has set a bot session string + api_id/api_hash in settings
  - One or more sources of type=telegram exist

Falls back to no-op if any of those are missing — silently. Telegram is a
power-user feature; we never error out on missing config.
"""
from __future__ import annotations

import logging
from typing import Optional

from ..db import get_db, transaction
from ..utils.iocs import classify_severity, extract
from ..utils.timing import now_iso, sha256_id

log = logging.getLogger(__name__)


def _telegram_configured() -> bool:
    conn = get_db()
    keys = ("telegram_api_id", "telegram_api_hash", "telegram_session")
    rows = conn.execute(
        f"SELECT key, value FROM settings WHERE key IN ({','.join('?' * len(keys))})",
        keys,
    ).fetchall()
    found = {r["key"]: r["value"] for r in rows}
    return all(found.get(k) for k in keys)


def _list_active_telegram_sources() -> list[dict]:
    conn = get_db()
    rows = conn.execute(
        "SELECT id, name, identifier FROM sources WHERE type='telegram' AND active=1"
    ).fetchall()
    return [dict(r) for r in rows]


async def run_telegram_ingest() -> list[dict]:
    """Pull recent messages from configured Telegram channels."""
    if not _telegram_configured():
        return []

    sources = _list_active_telegram_sources()
    if not sources:
        return []

    try:
        from telethon import TelegramClient
        from telethon.sessions import StringSession
    except ImportError:
        log.info("Telethon not installed; skipping Telegram ingest.")
        return []

    conn = get_db()
    cfg = {r["key"]: r["value"] for r in conn.execute(
        "SELECT key, value FROM settings WHERE key LIKE 'telegram_%'"
    )}

    api_id = int(cfg.get("telegram_api_id", "0") or "0")
    api_hash = cfg.get("telegram_api_hash", "") or ""
    session = cfg.get("telegram_session", "") or ""
    if not (api_id and api_hash and session):
        return []

    stats = []

    try:
        client = TelegramClient(StringSession(session), api_id, api_hash)
        await client.start()
    except Exception as e:
        log.warning("Telegram connect failed: %s", e)
        return [{"error": str(e)}]

    try:
        for src in sources:
            stat = {"source": src["name"], "new": 0, "iocs": 0}
            try:
                async for msg in client.iter_messages(src["identifier"], limit=50):
                    if not msg.text:
                        continue
                    msg_url = f"https://t.me/{src['identifier'].lstrip('@')}/{msg.id}"

                    row = conn.execute(
                        "SELECT 1 FROM feeds WHERE url = ?", (msg_url,)
                    ).fetchone()
                    if row:
                        continue

                    iocs = extract(msg.text)
                    severity = classify_severity(msg.text)
                    ts = now_iso()
                    feed_id = sha256_id("feed-tg", src["id"], str(msg.id))[:32]

                    with transaction() as conn2:
                        conn2.execute(
                            """
                            INSERT OR IGNORE INTO feeds
                              (id, source_id, source_name, source_type, title, content,
                               url, author, published_at, ingested_at, severity, ioc_count)
                            VALUES (?, ?, ?, 'telegram', ?, ?, ?, NULL, ?, ?, ?, ?)
                            """,
                            (
                                feed_id, src["id"], src["name"],
                                msg.text[:120], msg.text[:4000], msg_url,
                                msg.date.isoformat() if msg.date else None,
                                ts, severity, len(iocs),
                            ),
                        )
                        for ioc in iocs:
                            ioc_id = sha256_id("ioc", ioc["type"], ioc["value"])[:32]
                            conn2.execute(
                                """
                                INSERT INTO iocs
                                  (id, type, value, context, source_feed_id,
                                   severity, first_seen, last_seen, enriched, tlp, confidence)
                                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 'WHITE', 50)
                                ON CONFLICT(type, value) DO UPDATE SET last_seen=excluded.last_seen
                                """,
                                (
                                    ioc_id, ioc["type"], ioc["value"], ioc.get("context"),
                                    feed_id, severity, ts, ts,
                                ),
                            )
                    stat["new"] += 1
                    stat["iocs"] += len(iocs)
            except Exception as e:
                stat["error"] = str(e)
            stats.append(stat)
    finally:
        await client.disconnect()

    return stats
