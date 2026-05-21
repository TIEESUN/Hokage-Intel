"""
Background job scheduler.

  - RSS ingest          every 15 min
  - HTML scrape         every 30 min  (sites without RSS)
  - JSON ingest (KEV)   every 30 min
  - Telegram ingest     every 120 sec (skipped if not configured)
  - Ransomware victims  every 30 min
  - Cache cleanup       every 6 hours
"""
from __future__ import annotations

import asyncio
import logging

from apscheduler.schedulers.asyncio import AsyncIOScheduler

from .html_scraper import run_html_scrape
from .json_feeds import run_json_ingest
from .ransomware import run_ransomware_ingest
from .rss import run_rss_ingest
from .telegram import run_telegram_ingest
from .telegram_web import ingest_all_telegram_sources as run_telegram_web_ingest

log = logging.getLogger(__name__)


_scheduler: AsyncIOScheduler | None = None


async def _safe(coro_factory, name: str) -> None:
    try:
        result = await coro_factory()
        if result:
            log.info("[%s] %s", name, result if isinstance(result, dict) else f"{len(result)} items")
    except Exception as e:
        log.exception("[%s] crashed: %s", name, e)


async def _job_rss():
    await _safe(run_rss_ingest, "rss")


async def _job_html():
    await _safe(run_html_scrape, "html")


async def _job_json():
    await _safe(run_json_ingest, "json")


async def _job_telegram():
    await _safe(run_telegram_ingest, "telegram")


async def _job_telegram_web():
    """No-credentials Telegram via t.me/s/<channel> preview pages.
    Runs alongside the Telethon-based ingester — they're additive and
    operate on different sources (the Telethon one needs sources with
    Telethon-resolvable identifiers; this one just needs public channels)."""
    await _safe(run_telegram_web_ingest, "telegram_web")


async def _job_ransomware():
    await _safe(run_ransomware_ingest, "ransomware")


async def _job_cache_cleanup():
    """Drop cache entries older than 30d to prevent the DB ballooning."""
    from datetime import datetime, timezone, timedelta
    from ..db import transaction

    cutoff = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
    with transaction() as conn:
        cur = conn.execute(
            "DELETE FROM enrichment_cache WHERE cached_at < ?", (cutoff,)
        )
        log.info("[cache cleanup] %d rows pruned", cur.rowcount)


def start_scheduler() -> AsyncIOScheduler:
    global _scheduler
    if _scheduler is not None:
        return _scheduler

    s = AsyncIOScheduler(timezone="UTC")
    s.add_job(_job_rss, "interval", minutes=15, id="rss", next_run_time=None)
    s.add_job(_job_html, "interval", minutes=30, id="html", next_run_time=None)
    s.add_job(_job_json, "interval", minutes=30, id="json", next_run_time=None)
    s.add_job(_job_telegram, "interval", seconds=120, id="telegram", next_run_time=None)
    s.add_job(_job_telegram_web, "interval", minutes=15, id="telegram_web", next_run_time=None)
    s.add_job(_job_ransomware, "interval", minutes=30, id="ransomware", next_run_time=None)
    s.add_job(_job_cache_cleanup, "interval", hours=6, id="cache_cleanup")
    s.start()
    _scheduler = s

    asyncio.create_task(_initial_run())
    return s


async def _initial_run():
    """Fire off first ingest 5s after start so the UI has data fast."""
    await asyncio.sleep(5)
    await _job_rss()
    await _job_html()
    await _job_json()
    await _job_ransomware()
    await _job_telegram_web()


def stop_scheduler() -> None:
    global _scheduler
    if _scheduler is not None:
        try:
            _scheduler.shutdown(wait=False)
        except Exception:
            pass
        _scheduler = None
