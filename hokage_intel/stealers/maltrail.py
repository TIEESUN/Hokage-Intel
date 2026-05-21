"""
Maltrail static trails ingester.

Pulls per-malware-family .txt files from the maltrail GitHub repo at
`https://raw.githubusercontent.com/stamparm/maltrail/master/trails/static/malware/{family}.txt`
and parses them into our `stealer_iocs` table.

Each trail file has this format:
    # Copyright (c) 2014-2026 Maltrail developers (...)
    # Aliases: name1, name2, name3
    # Reference: https://...
    indicator1
    indicator2
    # Reference: https://...other-citation
    indicator3
    indicator4
    ...

Indicators can be:
    - plain IPs:         "1.2.3.4"
    - plain domains:     "evil-c2.example.com"
    - bare URLs:         "http://evil.com/path"
    - IP with port:      "1.2.3.4:8080"

We classify each by regex and store with attribution to the most recent
`# Reference:` line above it as `source_ref`.

LICENSE: maltrail is MIT-licensed; we're consuming their data, not their
code. We always cite the reference URL alongside each indicator so the
user can audit provenance.

Network: this module relies on raw.githubusercontent.com which is in our
allowlist. We pull each family file separately (~30 requests total when
ingesting all seed families). To avoid hammering GitHub, we cache the
file content under data/cache/maltrail/{family}.txt for 7 days.
"""
from __future__ import annotations

import json
import logging
import re
import time
from pathlib import Path
from typing import Iterable

from ..config import CACHE_DIR
from ..db import transaction
from ..utils.http import http_get
from ..utils.timing import now_iso, sha256_id
from .seed import STEALER_FAMILIES

log = logging.getLogger(__name__)

_MALTRAIL_BASE = "https://raw.githubusercontent.com/stamparm/maltrail/master/trails/static/malware"
_CACHE_DIR = CACHE_DIR / "maltrail"
_CACHE_TTL_SECS = 7 * 24 * 3600  # 7 days

# Regex patterns for classifying indicator lines
_IPV4_RE = re.compile(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(:\d{1,5})?$")
_URL_RE = re.compile(r"^https?://", re.IGNORECASE)
# Conservative domain regex: at least one dot, ASCII letters/digits/hyphens
_DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$")


def _classify(line: str) -> tuple[str, str] | None:
    """Return (indicator_type, normalized_value) or None if not parseable.

    indicator_type is one of: 'ip', 'domain', 'url'.
    URL+IP combos like 'http://1.2.3.4' get classified as 'url' (the path
    might matter).
    """
    s = line.strip()
    if not s:
        return None

    # URL first (most specific)
    if _URL_RE.match(s):
        return "url", s

    # IPv4 (with optional port)
    m = _IPV4_RE.match(s)
    if m:
        ip = m.group(1)
        port = m.group(2) or ""
        # Reject obviously-bad octets
        if all(0 <= int(o) <= 255 for o in ip.split(".")):
            return "ip", f"{ip}{port}"
        return None

    # Domain
    if _DOMAIN_RE.match(s):
        # Reject pure-numeric "domains" (those are bad regex matches)
        if not any(c.isalpha() for c in s):
            return None
        return "domain", s.lower()

    return None


def _parse_trail_file(text: str) -> list[dict]:
    """Parse a maltrail .txt file. Returns list of indicator dicts:
        {indicator, indicator_type, source_ref}
    """
    indicators: list[dict] = []
    current_ref: str | None = None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        # Comments — extract Reference URL if present
        if line.startswith("#"):
            if "Reference:" in line:
                # Could be "# Reference: https://..."
                ref = line.split("Reference:", 1)[1].strip()
                # Pull the first URL out of it
                m = re.search(r"https?://\S+", ref)
                current_ref = m.group(0) if m else ref or None
            continue
        # Data line
        cls = _classify(line)
        if cls is None:
            continue
        ind_type, value = cls
        indicators.append({
            "indicator": value,
            "indicator_type": ind_type,
            "source_ref": current_ref,
        })
    return indicators


async def _fetch_trail(filename: str) -> str | None:
    """Fetch a single trail file with on-disk cache + 7-day TTL."""
    _CACHE_DIR.mkdir(parents=True, exist_ok=True)
    cache_path = _CACHE_DIR / filename

    # Check cache freshness
    if cache_path.exists():
        age = time.time() - cache_path.stat().st_mtime
        if age < _CACHE_TTL_SECS:
            try:
                return cache_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                pass  # fall through to refetch

    url = f"{_MALTRAIL_BASE}/{filename}"
    resp = await http_get(
        "maltrail_trail", url, timeout=20.0,
        headers={
            "User-Agent": "Mozilla/5.0 (Hokage-Intel) python-httpx",
            "Accept": "text/plain",
        },
    )
    if resp is None or resp.status_code != 200:
        # If we have a stale cached copy, use it rather than failing entirely
        if cache_path.exists():
            try:
                return cache_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return None
        return None

    text = resp.text
    try:
        cache_path.write_text(text, encoding="utf-8")
    except OSError:
        pass
    return text


async def import_maltrail() -> dict:
    """Pull all seeded family trail files and populate stealer_iocs.

    Idempotent: re-running merges with existing entries (PK on
    sha256(family_id + indicator + indicator_type)) means duplicate rows
    are silently dropped via INSERT OR IGNORE.
    """
    stats = {
        "families_processed":  0,
        "families_with_files": 0,
        "files_fetched":       0,
        "files_failed":        0,
        "indicators_total":    0,
        "indicators_new":      0,
        "errors":              [],
        "ingested_at":         now_iso(),
    }
    ts = now_iso()

    for family in STEALER_FAMILIES:
        stats["families_processed"] += 1
        family_id = family["id"]
        family_indicators: list[dict] = []

        any_file_ok = False
        for filename in family.get("maltrail_files", []):
            text = await _fetch_trail(filename)
            if text is None:
                stats["files_failed"] += 1
                continue
            any_file_ok = True
            stats["files_fetched"] += 1
            indicators = _parse_trail_file(text)
            family_indicators.extend(indicators)

        if any_file_ok:
            stats["families_with_files"] += 1

        if not family_indicators:
            continue

        # De-dupe per family before insert
        seen: set[tuple[str, str]] = set()
        unique: list[dict] = []
        for ind in family_indicators:
            key = (ind["indicator_type"], ind["indicator"])
            if key in seen:
                continue
            seen.add(key)
            unique.append(ind)

        stats["indicators_total"] += len(unique)
        new_for_family = 0
        with transaction() as conn:
            for ind in unique:
                row_id = sha256_id(
                    "stealer_ioc",
                    family_id,
                    ind["indicator"],
                    ind["indicator_type"],
                    "maltrail",
                )[:32]
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO stealer_iocs
                        (id, family_id, indicator, indicator_type,
                         source, source_ref, confidence, first_seen, last_seen, ingested_at)
                    VALUES (?, ?, ?, ?, 'maltrail', ?, NULL, NULL, NULL, ?)
                    """,
                    (
                        row_id, family_id,
                        ind["indicator"], ind["indicator_type"],
                        ind.get("source_ref"),
                        ts,
                    ),
                )
                if cur.rowcount > 0:
                    new_for_family += 1
        stats["indicators_new"] += new_for_family

    log.info(
        "[maltrail] processed %d families, fetched %d files, %d failed, "
        "%d indicators total (%d new)",
        stats["families_processed"],
        stats["files_fetched"],
        stats["files_failed"],
        stats["indicators_total"],
        stats["indicators_new"],
    )
    return stats
