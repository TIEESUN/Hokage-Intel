"""
HTML-scrape ingester.

For sites that don't expose an RSS or JSON feed, we scrape the public
"latest articles" or "advisory list" page directly. Each scraper recipe
specifies:

  - listing_url   : the page to fetch
  - link_pattern  : regex matched against href attributes; capturing group 1
                    is treated as the article title (optional)
  - title_pattern : optional regex over surrounding HTML to extract a title
                    when the href text alone is too short
  - base_url      : prepended to relative hrefs

The scraper is HTML-based, not Selenium — JS-rendered SPAs (Mandiant uses one)
need a different approach (the cloud.google.com/blog page mostly renders
articles in HTML so we can still pull most links from raw HTML).

Recipes live in data/seed/scrape_recipes.json. Anyone can add more.
"""
from __future__ import annotations

import json
import logging
import re
import urllib.parse
from html import unescape

from bs4 import BeautifulSoup

from ..config import SEED_DIR
from ..db import get_db, transaction
from ..utils.http import http_get
from ..utils.iocs import classify_severity, extract
from ..utils.timing import now_iso, sha256_id

log = logging.getLogger(__name__)


_AUTO_RETIRE_THRESHOLD = 5

_BROWSER_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.5",
}


def _record_failure(source_id: str, error_msg: str) -> None:
    with transaction() as conn:
        conn.execute(
            """
            UPDATE sources
               SET consecutive_failures = consecutive_failures + 1,
                   last_error = ?, last_scraped = ?
             WHERE id = ?
            """,
            (error_msg, now_iso(), source_id),
        )
        row = conn.execute(
            "SELECT consecutive_failures FROM sources WHERE id = ?", (source_id,)
        ).fetchone()
        if row and row["consecutive_failures"] >= _AUTO_RETIRE_THRESHOLD:
            conn.execute(
                "UPDATE sources SET retired = 1, active = 0, last_error = ? WHERE id = ?",
                (
                    f"Auto-retired after {_AUTO_RETIRE_THRESHOLD} failures: {error_msg}",
                    source_id,
                ),
            )


def _load_recipes() -> dict[str, dict]:
    """Load scrape recipes keyed by source identifier."""
    path = SEED_DIR / "scrape_recipes.json"
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text())
    except Exception as e:
        log.warning("Failed to load scrape_recipes.json: %s", e)
        return {}
    return {r["identifier"]: r for r in data if "identifier" in r}


def _list_active_html_sources() -> list[dict]:
    conn = get_db()
    rows = conn.execute(
        "SELECT id, name, identifier, category FROM sources "
        "WHERE type='html' AND active=1 AND retired=0"
    ).fetchall()
    return [dict(r) for r in rows]


def _scrape_listing(html: str, recipe: dict) -> list[dict]:
    """Return [{url, title}] tuples extracted via the recipe."""
    base_url = recipe.get("base_url", "")
    link_pattern = recipe.get("link_pattern")
    title_selector = recipe.get("title_selector")  # optional CSS-like fallback
    soup = BeautifulSoup(html, "html.parser")

    items: list[dict] = []
    seen: set[str] = set()
    pat = re.compile(link_pattern) if link_pattern else None

    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        if not href:
            continue
        if pat and not pat.search(href):
            continue
        full_url = urllib.parse.urljoin(base_url, href)
        if full_url in seen:
            continue
        title = a.get_text(strip=True)
        # If the link text is too short, try the parent's text
        if len(title) < 5 and a.parent:
            title = a.parent.get_text(" ", strip=True)[:200]
        if not title:
            continue
        title = unescape(title)
        seen.add(full_url)
        items.append({"url": full_url, "title": title})

    # Cap to most recent N (listing pages usually order newest-first)
    return items[: recipe.get("max_items", 30)]


async def _ingest_one(source: dict, recipes: dict[str, dict]) -> dict:
    stats = {"source": source["name"], "fetched": 0, "new": 0, "iocs": 0, "error": None}
    recipe = recipes.get(source["identifier"])
    if not recipe:
        stats["error"] = "no scrape recipe configured"
        _record_failure(source["id"], stats["error"])
        return stats

    listing_url = recipe.get("listing_url") or source["identifier"]
    resp = await http_get("html_scrape", listing_url, headers=_BROWSER_HEADERS, timeout=20.0)
    if resp is None or resp.status_code != 200:
        msg = f"HTTP {resp.status_code if resp else 'timeout'}"
        stats["error"] = msg
        _record_failure(source["id"], msg)
        return stats

    items = _scrape_listing(resp.text or "", recipe)
    stats["fetched"] = len(items)
    if not items:
        stats["error"] = "no items matched recipe"
        _record_failure(source["id"], stats["error"])
        return stats

    new_count = 0
    ioc_total = 0
    ts = now_iso()

    with transaction() as conn:
        for it in items:
            row = conn.execute(
                "SELECT 1 FROM feeds WHERE url = ?", (it["url"],)
            ).fetchone()
            if row:
                continue

            severity = classify_severity(it["title"])
            iocs = extract(it["title"])

            feed_id = sha256_id("feed-html", source["id"], it["url"])[:32]
            conn.execute(
                """
                INSERT OR IGNORE INTO feeds
                  (id, source_id, source_name, source_type, title, content, url,
                   author, published_at, ingested_at, severity, ioc_count)
                VALUES (?, ?, ?, 'article', ?, ?, ?, NULL, ?, ?, ?, ?)
                """,
                (
                    feed_id, source["id"], source["name"], it["title"],
                    "", it["url"], ts, ts, severity, len(iocs),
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
                    ON CONFLICT(type, value) DO UPDATE SET last_seen = excluded.last_seen
                    """,
                    (ioc_id, ioc["type"], ioc["value"], ioc.get("context"),
                     feed_id, severity, ts, ts),
                )
                ioc_total += 1
            new_count += 1

        # Mark source healthy
        conn.execute(
            """
            UPDATE sources
               SET last_scraped = ?, scrape_count = scrape_count + 1,
                   last_error = NULL, consecutive_failures = 0
             WHERE id = ?
            """,
            (ts, source["id"]),
        )

    stats["new"] = new_count
    stats["iocs"] = ioc_total
    return stats


async def run_html_scrape() -> list[dict]:
    sources = _list_active_html_sources()
    if not sources:
        return []
    recipes = _load_recipes()
    out = []
    for s in sources:
        try:
            out.append(await _ingest_one(s, recipes))
        except Exception as e:
            log.exception("HTML scrape failed for %s", s["name"])
            out.append({"source": s["name"], "error": str(e)})
    return out
