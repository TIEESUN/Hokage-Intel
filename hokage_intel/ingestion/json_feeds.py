"""
JSON-feed ingestion (CISA KEV format and similar).

CISA killed their RSS in May 2025 but maintains the KEV catalog as JSON at:
  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json

Each KEV entry includes a CVE ID + vendor + product + due date + notes.
We ingest each entry as a feed row with severity=critical (it's the KEV list,
by definition every entry is actively exploited) and extract the CVE as an IOC.
"""
from __future__ import annotations

import logging

from ..db import get_db, transaction
from ..utils.http import http_get
from ..utils.iocs import extract
from ..utils.timing import now_iso, sha256_id

log = logging.getLogger(__name__)


_AUTO_RETIRE_THRESHOLD = 5


def _list_active_json_sources() -> list[dict]:
    conn = get_db()
    rows = conn.execute(
        "SELECT id, name, identifier, category FROM sources "
        "WHERE type='json' AND active=1 AND retired=0"
    ).fetchall()
    return [dict(r) for r in rows]


def _record_json_failure(source_id: str, error_msg: str) -> None:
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
                (f"Auto-retired after {_AUTO_RETIRE_THRESHOLD} failures: {error_msg}", source_id),
            )


async def _ingest_kev(source: dict) -> dict:
    """Pull CISA KEV catalog and turn each entry into a feed + CVE IOC."""
    stats = {"source": source["name"], "fetched": 0, "new": 0, "iocs": 0, "error": None}

    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/120.0.0.0 Safari/537.36"
        ),
        "Accept": "application/json",
    }
    resp = await http_get("json_ingest", source["identifier"], headers=headers, timeout=30.0)
    if resp is None or resp.status_code != 200:
        msg = f"HTTP {resp.status_code if resp else 'timeout'}"
        stats["error"] = msg
        _record_json_failure(source["id"], msg)
        return stats

    try:
        data = resp.json()
    except Exception as e:
        stats["error"] = f"parse: {e}"
        _record_json_failure(source["id"], stats["error"])
        return stats

    vulns = data.get("vulnerabilities") or []
    stats["fetched"] = len(vulns)
    if not vulns:
        stats["error"] = "no entries"
        _record_json_failure(source["id"], stats["error"])
        return stats

    new_count = 0
    ioc_total = 0
    ts = now_iso()

    with transaction() as conn:
        for v in vulns:
            cve_id = (v.get("cveID") or "").strip().upper()
            if not cve_id.startswith("CVE-"):
                continue

            url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
            row = conn.execute("SELECT 1 FROM feeds WHERE url = ?", (url,)).fetchone()
            if row:
                continue

            vendor = v.get("vendorProject") or ""
            product = v.get("product") or ""
            name = v.get("vulnerabilityName") or cve_id
            desc = v.get("shortDescription") or ""
            date_added = v.get("dateAdded") or ""

            title = f"[KEV] {cve_id}: {vendor} {product} — {name}".strip()
            content = (
                f"CVE: {cve_id}\nVendor: {vendor}\nProduct: {product}\n"
                f"Date added: {date_added}\nDue date: {v.get('dueDate', '')}\n\n"
                f"{desc}\n\n"
                f"Required action: {v.get('requiredAction', '')}\n"
                f"Known ransomware use: {v.get('knownRansomwareCampaignUse', 'Unknown')}"
            )

            feed_id = sha256_id("feed-kev", source["id"], cve_id)[:32]
            conn.execute(
                """
                INSERT OR IGNORE INTO feeds
                  (id, source_id, source_name, source_type, title, content, url,
                   author, published_at, ingested_at, severity, ioc_count)
                VALUES (?, ?, ?, 'article', ?, ?, ?, NULL, ?, ?, 'critical', 1)
                """,
                (feed_id, source["id"], source["name"],
                 title, content, url, date_added or ts, ts),
            )

            # Always insert the CVE IOC
            ioc_id = sha256_id("ioc", "cve", cve_id)[:32]
            conn.execute(
                """
                INSERT INTO iocs
                  (id, type, value, context, source_feed_id, severity,
                   first_seen, last_seen, enriched, tlp, confidence)
                VALUES (?, 'cve', ?, ?, ?, 'critical', ?, ?, 0, 'WHITE', 90)
                ON CONFLICT(type, value) DO UPDATE SET
                  last_seen = excluded.last_seen,
                  severity = 'critical',
                  source_feed_id = COALESCE(iocs.source_feed_id, excluded.source_feed_id)
                """,
                (ioc_id, cve_id, desc[:500], feed_id, ts, ts),
            )

            # Also pull any extra IOCs from the description
            for extra in extract(content):
                if extra["type"] == "cve" and extra["value"] == cve_id:
                    continue
                eid = sha256_id("ioc", extra["type"], extra["value"])[:32]
                conn.execute(
                    """
                    INSERT INTO iocs
                      (id, type, value, context, source_feed_id, severity,
                       first_seen, last_seen, enriched, tlp, confidence)
                    VALUES (?, ?, ?, ?, ?, 'high', ?, ?, 0, 'WHITE', 70)
                    ON CONFLICT(type, value) DO UPDATE SET last_seen = excluded.last_seen
                    """,
                    (eid, extra["type"], extra["value"],
                     extra.get("context"), feed_id, ts, ts),
                )
                ioc_total += 1

            new_count += 1
            ioc_total += 1

        # Mark source as healthy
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


async def run_json_ingest() -> list[dict]:
    sources = _list_active_json_sources()
    if not sources:
        return []
    out = []
    for s in sources:
        try:
            out.append(await _ingest_kev(s))
        except Exception as e:
            log.exception("JSON ingest failed for %s", s["name"])
            out.append({"source": s["name"], "error": str(e)})
    return out
