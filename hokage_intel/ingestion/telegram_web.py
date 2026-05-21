"""
Telegram channel ingester via the public web preview (t.me/s/<channel>).

This is the no-auth path for Telegram monitoring. Telegram exposes every
public channel's recent messages as plain HTML at
    https://t.me/s/<channelname>
which is what Google indexes. We just HTTP GET that URL, parse the HTML,
extract messages, and persist them to the existing `feeds` table.

KEY DIFFERENCES from ingestion/telegram.py:
  - That one uses Telethon (MTProto API), needs api_id + api_hash + session
  - This one needs ZERO credentials — works on any public channel
  - That one can read private channels you're invited to
  - This one only sees public channels (most threat-intel channels ARE public)

LIMITATIONS of this approach:
  - Only the last ~50 messages per fetch (Telegram's preview page is paginated
    via ?before=<id> but for our use case the last 50 is plenty since we
    poll regularly)
  - No comments (rendered client-side, not in the HTML)
  - Channels marked "Sensitive content" don't expose their preview pages
  - Some channels disable preview entirely — those return a "join Telegram"
    splash page; we detect that and skip cleanly

RATE LIMITING:
  Telegram rate-limits per-IP for these preview pages, but generously
  enough that one request every 30+ seconds works fine. We schedule
  Telegram fetches alongside RSS — 30 min cadence by default — so we're
  well under any threshold.

DEDUPE:
  Each Telegram message has a permanent ID embedded in the HTML as a
  `data-post="<channel>/<message_id>"` attribute. We derive feed row IDs
  from sha256(source_id + post_id) so re-fetches of the same channel
  silently dedupe via INSERT OR IGNORE on the feeds table.
"""
from __future__ import annotations

import logging
import re
from datetime import datetime
from html import unescape
from typing import Iterable

from ..db import get_db, transaction
from ..utils.http import http_get
from ..utils.iocs import classify_severity, extract
from ..utils.timing import now_iso, sha256_id

log = logging.getLogger(__name__)


# ----------------------------------------------------------------------
# Source / channel name handling
# ----------------------------------------------------------------------

def normalize_channel(identifier: str) -> str | None:
    """Convert arbitrary user input ("@vxunderground", "https://t.me/vxunderground",
    "t.me/s/vxunderground", "vxunderground") into the canonical channel
    username — no leading @, no URL parts, lowercase letters/digits/underscore.

    Returns None for invalid input.
    """
    if not identifier:
        return None
    s = identifier.strip()
    # Strip protocol
    s = re.sub(r"^https?://", "", s, flags=re.IGNORECASE)
    # Strip leading t.me/ or t.me/s/
    s = re.sub(r"^t\.me/(?:s/)?", "", s, flags=re.IGNORECASE)
    # Strip @ if user typed it
    s = s.lstrip("@")
    # Strip query string / trailing slash
    s = s.split("?")[0].split("#")[0].rstrip("/")
    # Telegram usernames are 5-32 chars, [a-zA-Z0-9_]
    if not re.fullmatch(r"[a-zA-Z0-9_]{4,32}", s):
        return None
    return s.lower()


def channel_url(channel: str) -> str:
    """Public web-preview URL for a channel."""
    return f"https://t.me/s/{channel}"


# ----------------------------------------------------------------------
# HTML parser
# ----------------------------------------------------------------------
# Telegram's preview HTML is stable and well-formed. We use regex rather
# than pulling in BeautifulSoup because the page structure is rigid and
# we only need a few specific fields per post.

# Each post is a <div class="tgme_widget_message_wrap ..."> block
_POST_BLOCK_RE = re.compile(
    r'<div\s+class="tgme_widget_message_wrap[^"]*">(.*?)</div>\s*</div>\s*</div>',
    re.DOTALL,
)
# Permanent post id: data-post="vxunderground/12345"
_POST_ID_RE = re.compile(r'data-post="([^"]+)"')
# Message body: <div class="tgme_widget_message_text js-message_text" ...>BODY</div>
_TEXT_RE = re.compile(
    r'<div\s+class="tgme_widget_message_text[^"]*"[^>]*>(.*?)</div>',
    re.DOTALL,
)
# Published time: <time datetime="2026-05-11T08:30:00+00:00" ...>
_TIME_RE = re.compile(r'<time\s+datetime="([^"]+)"')
# Views: <span class="tgme_widget_message_views">5.2K</span>
_VIEWS_RE = re.compile(
    r'<span\s+class="tgme_widget_message_views">([^<]+)</span>'
)
# Channel title (top of page): <div class="tgme_channel_info_header_title">...
_CHANNEL_TITLE_RE = re.compile(
    r'<div\s+class="tgme_channel_info_header_title"[^>]*>'
    r'(?:<span[^>]*>)?\s*([^<]+?)\s*(?:</span>)?</div>',
    re.DOTALL,
)
# Strip HTML tags
_TAG_RE = re.compile(r"<[^>]+>")


def _strip_html(html: str) -> str:
    """Convert message HTML to plain text. Replaces <br> with newlines,
    strips other tags, unescapes entities, collapses whitespace."""
    if not html:
        return ""
    # Replace <br> with newlines before stripping tags
    text = re.sub(r"<br\s*/?>", "\n", html, flags=re.IGNORECASE)
    # <a href="...">text</a> → text (keeping URL is messy; URLs in body text
    # are usually written out explicitly anyway in TG channel posts)
    text = _TAG_RE.sub("", text)
    text = unescape(text)
    # Collapse runs of whitespace, preserve newlines
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n\s*\n+", "\n\n", text)
    return text.strip()


def _parse_views(views_str: str) -> int | None:
    """'5.2K' → 5200, '1.3M' → 1300000, '42' → 42. None on parse error."""
    if not views_str:
        return None
    s = views_str.strip().upper()
    try:
        if s.endswith("K"):
            return int(float(s[:-1]) * 1000)
        if s.endswith("M"):
            return int(float(s[:-1]) * 1_000_000)
        return int(s)
    except (ValueError, AttributeError):
        return None


def parse_channel_html(channel: str, html: str) -> dict:
    """Parse a t.me/s/<channel> HTML page. Returns:
        {
          "channel_title": str | None,
          "messages": [
            {"post_id": str, "url": str, "text": str, "published_at": iso8601, "views": int|None},
            ...
          ]
        }
    Order: oldest → newest (we reverse what Telegram sends so callers can
    INSERT OR IGNORE in chronological order).
    """
    result: dict = {"channel_title": None, "messages": []}

    title_m = _CHANNEL_TITLE_RE.search(html)
    if title_m:
        result["channel_title"] = unescape(title_m.group(1).strip())

    for block in _POST_BLOCK_RE.findall(html):
        pid_m = _POST_ID_RE.search(block)
        if not pid_m:
            continue
        post_id = pid_m.group(1)  # "channel/12345"
        # Pages sometimes include sponsored / promoted blocks that point at
        # ?p=... links — only accept "channel/<digits>" form.
        if "/" not in post_id or not post_id.split("/")[-1].isdigit():
            continue
        # Sometimes Telegram returns posts for OTHER channels (e.g. forwarded
        # source previews). Only keep our channel's own posts.
        if post_id.split("/", 1)[0].lower() != channel.lower():
            continue

        text_m = _TEXT_RE.search(block)
        text = _strip_html(text_m.group(1)) if text_m else ""

        time_m = _TIME_RE.search(block)
        published_at = time_m.group(1) if time_m else None
        # Normalize ISO format
        if published_at:
            try:
                # Already ISO-8601 from Telegram, just round-trip to ensure
                # consistency with the rest of the platform
                dt = datetime.fromisoformat(published_at.replace("Z", "+00:00"))
                published_at = dt.isoformat()
            except Exception:
                pass

        views_m = _VIEWS_RE.search(block)
        views = _parse_views(views_m.group(1)) if views_m else None

        # Skip posts with NO text and NO views info — likely media-only
        # posts where the preview HTML is too thin to be useful. Threat-intel
        # channels almost always have text alongside any media.
        if not text and views is None:
            continue

        result["messages"].append({
            "post_id":      post_id,
            "url":          f"https://t.me/{post_id}",
            "text":         text,
            "published_at": published_at,
            "views":        views,
        })

    # Telegram returns newest-first. Reverse to oldest-first so the iteration
    # below inserts in chronological order.
    result["messages"].reverse()
    return result


# ----------------------------------------------------------------------
# Ingestion
# ----------------------------------------------------------------------

async def _fetch_channel(channel: str) -> str | None:
    """GET the t.me/s/<channel> page. Returns HTML on success, None otherwise.

    Telegram returns 200 even for channels that don't exist, with body
    "If you have Telegram, you can view and join @nonexistent right away."
    We let the parser handle that case — no messages will be found.
    """
    url = channel_url(channel)
    resp = await http_get(
        "telegram_preview", url, timeout=20.0,
        headers={
            # A real-browser UA increases the chance Telegram serves the
            # full preview rather than the JS-redirect splash page.
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/120.0.0.0 Safari/537.36"
            ),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
        },
    )
    if resp is None:
        return None
    if resp.status_code != 200:
        log.info("[telegram-web] %s returned HTTP %d", url, resp.status_code)
        return None
    return resp.text


def _persist_messages(
    source: dict,
    channel: str,
    channel_title: str | None,
    messages: list[dict],
) -> tuple[int, int]:
    """Insert messages into the feeds table + extract IOCs.
    Returns (new_messages_inserted, iocs_extracted)."""
    new_count = 0
    ioc_count_total = 0
    ts = now_iso()

    with transaction() as conn:
        for msg in messages:
            text = msg["text"]
            url  = msg["url"]
            # First non-empty line of body is the title; cap to 200 chars
            first_line = ""
            for ln in (text or "").splitlines():
                if ln.strip():
                    first_line = ln.strip()
                    break
            title = first_line[:200] if first_line else f"Post {msg['post_id']}"

            # Severity + IOC extraction on the full text
            iocs = extract(text or "")
            sev = classify_severity(text or "")

            feed_id = sha256_id("feed", source["id"], msg["post_id"])[:32]

            cur = conn.execute(
                """
                INSERT OR IGNORE INTO feeds
                  (id, source_id, source_name, source_type, title, content, url,
                   author, published_at, ingested_at, severity, ioc_count)
                VALUES (?, ?, ?, 'telegram', ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    feed_id, source["id"], source["name"],
                    title, text or "", url,
                    channel_title or channel,  # author = channel name
                    msg["published_at"], ts, sev, len(iocs),
                ),
            )
            if cur.rowcount == 0:
                continue  # duplicate — skip IOC insert too
            new_count += 1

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
                        feed_id, sev, ts, ts,
                    ),
                )
                ioc_count_total += 1

    return new_count, ioc_count_total


async def ingest_one_telegram_source(source: dict) -> dict:
    """Pull recent posts for one Telegram source (single channel).

    `source` is a row from the `sources` table with type='telegram' and
    identifier=<channel username>.
    """
    stats = {
        "channel":      source.get("identifier"),
        "fetched":      0,  # alias for messages — keeps stat shape consistent with RSS
        "messages":     0,
        "new":          0,
        "iocs":         0,
        "error":        None,
    }
    channel = normalize_channel(source.get("identifier") or "")
    if not channel:
        stats["error"] = "invalid channel identifier"
        return stats

    html = await _fetch_channel(channel)
    if html is None:
        stats["error"] = "fetch failed"
        return stats

    parsed = parse_channel_html(channel, html)
    stats["messages"] = len(parsed["messages"])
    stats["fetched"]  = len(parsed["messages"])
    if parsed["messages"]:
        new_count, ioc_count = _persist_messages(
            source, channel, parsed.get("channel_title"), parsed["messages"],
        )
        stats["new"]  = new_count
        stats["iocs"] = ioc_count
    return stats


async def ingest_all_telegram_sources() -> dict:
    """Iterate every active source of type='telegram' and pull its posts.

    This is called from the scheduler alongside RSS / JSON / HTML ingest.
    """
    overall = {
        "sources":          0,
        "messages":         0,
        "new":              0,
        "iocs":             0,
        "errors":           [],
        "per_channel":      [],
    }

    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM sources WHERE type = 'telegram' AND COALESCE(retired, 0) = 0"
    ).fetchall()
    overall["sources"] = len(rows)

    for row in rows:
        # sqlite3.Row → dict for our helper
        source = dict(row)
        try:
            stats = await ingest_one_telegram_source(source)
        except Exception as e:
            log.warning("[telegram-web] %s failed: %s", source.get("identifier"), e)
            stats = {"channel": source.get("identifier"), "error": str(e),
                     "messages": 0, "new": 0, "iocs": 0}
        overall["messages"] += stats.get("messages", 0)
        overall["new"]      += stats.get("new", 0)
        overall["iocs"]     += stats.get("iocs", 0)
        if stats.get("error"):
            overall["errors"].append({"channel": stats["channel"], "error": stats["error"]})
        overall["per_channel"].append(stats)

    if overall["sources"] > 0:
        log.info(
            "[telegram-web] %d channels · %d new posts · %d IOCs",
            overall["sources"], overall["new"], overall["iocs"],
        )
    return overall


# ----------------------------------------------------------------------
# Channel discovery / validation (for the /sources add UI)
# ----------------------------------------------------------------------

async def validate_channel(channel: str) -> dict:
    """Used by the 'Add Telegram channel' UI on /sources to pre-flight
    a channel before saving it. Returns:
        {
          "ok": bool,
          "channel": "<normalized>",
          "title": str | None,
          "sample_message_count": int,
          "error": str | None
        }
    """
    norm = normalize_channel(channel)
    if not norm:
        return {"ok": False, "error": "Invalid channel username/URL"}
    html = await _fetch_channel(norm)
    if html is None:
        return {"ok": False, "channel": norm, "error": "Couldn't fetch channel page"}
    parsed = parse_channel_html(norm, html)
    if not parsed["messages"]:
        return {
            "ok": False, "channel": norm,
            "title": parsed.get("channel_title"),
            "error": (
                "Channel exists but no public preview is available. "
                "Either the channel is private, marked sensitive, or has "
                "preview disabled."
            ),
        }
    return {
        "ok": True,
        "channel": norm,
        "title": parsed.get("channel_title"),
        "sample_message_count": len(parsed["messages"]),
        "error": None,
    }
