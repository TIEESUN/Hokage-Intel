"""
RSS feed ingestion.

For each active source of type=rss:
  - fetch and parse with feedparser
  - dedup against feeds.url
  - extract IOCs from title + summary, classify severity
  - insert feed row + IOC rows in single transaction

Errors are recorded against the source row (last_error) but do not raise.
"""
from __future__ import annotations

import asyncio
import logging
from typing import Iterable

import feedparser
from bs4 import BeautifulSoup

from ..db import get_db, transaction
from ..utils.http import http_get
from ..utils.iocs import classify_severity, extract
from ..utils.timing import now_iso, sha256_id

log = logging.getLogger(__name__)


def _strip_html(s: str | None) -> str:
    if not s:
        return ""
    try:
        return BeautifulSoup(s, "html.parser").get_text(" ", strip=True)
    except Exception:
        return s


# How many consecutive failures before a source auto-retires.
_AUTO_RETIRE_THRESHOLD = 5
# Don't show ERR in the UI for 1-2 transient failures (most are noise).
_ERR_DISPLAY_THRESHOLD = 3


def _list_active_rss_sources() -> list[dict]:
    conn = get_db()
    rows = conn.execute(
        "SELECT id, name, identifier, category FROM sources "
        "WHERE type='rss' AND active=1 AND retired=0"
    ).fetchall()
    return [dict(r) for r in rows]


def _record_failure(source_id: str, error_msg: str) -> None:
    """Increment consecutive_failures. Auto-retire after threshold hits."""
    with transaction() as conn:
        # Increment the counter
        conn.execute(
            """
            UPDATE sources
               SET consecutive_failures = consecutive_failures + 1,
                   last_error = ?,
                   last_scraped = ?
             WHERE id = ?
            """,
            (error_msg, now_iso(), source_id),
        )
        # Now check if we should retire
        row = conn.execute(
            "SELECT consecutive_failures FROM sources WHERE id = ?", (source_id,)
        ).fetchone()
        if row and row["consecutive_failures"] >= _AUTO_RETIRE_THRESHOLD:
            conn.execute(
                """
                UPDATE sources
                   SET retired = 1, active = 0,
                       last_error = ?
                 WHERE id = ?
                """,
                (
                    f"Auto-retired after {_AUTO_RETIRE_THRESHOLD} consecutive failures. "
                    f"Last error: {error_msg}",
                    source_id,
                ),
            )
            log.warning(
                "Auto-retired source %s after %d failures: %s",
                source_id, _AUTO_RETIRE_THRESHOLD, error_msg,
            )


def _feed_already_seen(url: str) -> bool:
    if not url:
        return False
    conn = get_db()
    row = conn.execute("SELECT 1 FROM feeds WHERE url = ?", (url,)).fetchone()
    return row is not None


def _store_feed_and_iocs(
    source: dict,
    title: str,
    content: str,
    url: str,
    author: str | None,
    published_at: str | None,
    severity: str,
    iocs: list[dict],
) -> str:
    feed_id = sha256_id("feed", source["id"], url)[:32]
    ts = now_iso()
    with transaction() as conn:
        conn.execute(
            """
            INSERT OR IGNORE INTO feeds
              (id, source_id, source_name, source_type, title, content, url, author,
               published_at, ingested_at, severity, ioc_count)
            VALUES (?, ?, ?, 'rss', ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                feed_id, source["id"], source["name"], title, content, url,
                author, published_at, ts, severity, len(iocs),
            ),
        )

        for ioc in iocs:
            ioc_id = sha256_id("ioc", ioc["type"], ioc["value"])[:32]
            conn.execute(
                """
                INSERT INTO iocs
                  (id, type, value, context, source_feed_id, severity,
                   first_seen, last_seen, enriched, tlp, confidence)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 'WHITE', 50)
                ON CONFLICT(type, value) DO UPDATE SET
                  last_seen = excluded.last_seen,
                  source_feed_id = COALESCE(iocs.source_feed_id, excluded.source_feed_id)
                """,
                (
                    ioc_id, ioc["type"], ioc["value"], ioc.get("context"),
                    feed_id, severity, ts, ts,
                ),
            )
    return feed_id


async def _ingest_one(source: dict) -> dict:
    """Fetch + parse + store one source. Returns stats."""
    stats = {"source": source["name"], "fetched": 0, "new": 0, "iocs": 0, "error": None}

    # Some sites reject our default UA. Use a browser-style UA for RSS only.
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/120.0.0.0 Safari/537.36"
        ),
        "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml, */*",
    }
    resp = await http_get("rss_ingest", source["identifier"], headers=headers, timeout=20.0)
    if resp is None:
        stats["error"] = "timeout"
        _record_failure(source["id"], stats["error"])
        return stats

    # Some feeds return non-200 on first hit but recover; we only treat it as a
    # hard error if we got nothing parseable. feedparser is lenient and often
    # extracts entries even from "bozo" feeds.
    parsed = feedparser.parse(resp.text)
    entries = parsed.get("entries") or []
    stats["fetched"] = len(entries)

    if not entries:
        # Nothing came out — record as failure.
        bozo_msg = ""
        if parsed.get("bozo"):
            bozo_msg = str(parsed.get("bozo_exception", "malformed feed"))[:200]
        stats["error"] = bozo_msg or f"HTTP {resp.status_code}: no entries"
        _record_failure(source["id"], stats["error"])
        return stats

    new_count = 0
    ioc_total = 0
    for entry in entries:
        url = (entry.get("link") or "").strip()
        if not url or _feed_already_seen(url):
            continue

        title = (entry.get("title") or "").strip()
        author = (entry.get("author") or "").strip() or None
        published_at = (
            entry.get("published")
            or entry.get("updated")
            or entry.get("created")
            or None
        )
        summary = entry.get("summary") or entry.get("description") or ""
        content_blob = ""
        for c in entry.get("content", []) or []:
            content_blob += " " + (c.get("value") or "")
        text = _strip_html(title + " " + summary + " " + content_blob)
        severity = classify_severity(text)

        iocs = extract(text)
        ioc_total += len(iocs)

        try:
            _store_feed_and_iocs(
                source=source,
                title=title,
                content=_strip_html(summary)[:4000],
                url=url,
                author=author,
                published_at=published_at,
                severity=severity,
                iocs=iocs,
            )
            new_count += 1
        except Exception as e:
            log.warning("Failed to store feed entry %s: %s", url, e)

    stats["new"] = new_count
    stats["iocs"] = ioc_total

    # Got entries — this fetch SUCCEEDED. Clear stale errors + reset counter.
    with transaction() as conn:
        conn.execute(
            """
            UPDATE sources
               SET last_scraped = ?,
                   scrape_count = scrape_count + 1,
                   last_error = NULL,
                   consecutive_failures = 0
             WHERE id = ?
            """,
            (now_iso(), source["id"]),
        )
    return stats


async def run_rss_ingest() -> list[dict]:
    """Run RSS ingest across all active sources, concurrently with cap."""
    sources = _list_active_rss_sources()
    if not sources:
        return []

    sem = asyncio.Semaphore(8)

    async def _bounded(s: dict) -> dict:
        async with sem:
            return await _ingest_one(s)

    return await asyncio.gather(*[_bounded(s) for s in sources])
