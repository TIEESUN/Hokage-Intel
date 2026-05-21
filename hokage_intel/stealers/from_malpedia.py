"""
Direct infostealer family puller from Malpedia.

Replaces the older "autotag what's already in the DB" approach with a real
network fetch: hits Malpedia's `/api/get/families` (cached for 7 days),
filters every family that looks like an infostealer using name/description
heuristics, and inserts up to `limit` of them into `malware_families` with
`category='stealer'`.

Why a limit? Malpedia tracks ~3,400 families. The user shouldn't have to
download them all to get useful results — most installations only need the
top 50-100 for the threat surface they care about. So the UI exposes a
quantity selector (50 / 100 / 250 / 500 / 1000 / all) and we honor it.

Heuristics are identical to autotag.py so behavior is consistent — only
the source of the data changes (network fetch vs already-imported DB rows).
"""
from __future__ import annotations

import json
import logging
import re
import time
from typing import Any

from ..config import CACHE_DIR
from ..db import transaction
from ..utils.http import http_get
from ..utils.timing import now_iso

log = logging.getLogger(__name__)

_BASE = "https://malpedia.caad.fkie.fraunhofer.de"
_FAMILIES_URL = f"{_BASE}/api/get/families"
_CACHE_DIR = CACHE_DIR
_FAMILIES_CACHE = _CACHE_DIR / "malpedia-families.json"
_CACHE_TTL_SECS = 7 * 24 * 3600

# Heuristics (kept in sync with stealers/autotag.py)
_STRONG_DESC_PATTERNS = [
    re.compile(r"\binfo[\s\-]?stealer\b",        re.IGNORECASE),
    re.compile(r"\binformation[\s\-]?stealer\b", re.IGNORECASE),
    re.compile(r"\bcredential[\s\-]?stealer\b",  re.IGNORECASE),
    re.compile(r"\bpassword[\s\-]?stealer\b",    re.IGNORECASE),
    re.compile(r"\bdata[\s\-]?stealer\b",        re.IGNORECASE),
    re.compile(r"\bbrowser[\s\-]?stealer\b",     re.IGNORECASE),
    re.compile(r"\bwallet[\s\-]?stealer\b",      re.IGNORECASE),
    re.compile(r"\bcrypto[\s\-]?stealer\b",      re.IGNORECASE),
]
_NAME_PATTERNS = [
    re.compile(r"\bstealer\b",   re.IGNORECASE),
    re.compile(r"\bkeylogger\b", re.IGNORECASE),
    re.compile(r"\bclipper\b",   re.IGNORECASE),
]
_ANTI_PATTERNS = [
    re.compile(r"\bransomware\b",     re.IGNORECASE),
    re.compile(r"\bencrypts files\b", re.IGNORECASE),
    re.compile(r"\bwiper\b",          re.IGNORECASE),
]


def _looks_like_stealer(name: str, aliases: list[str], description: str) -> bool:
    hay_name = name + " " + " ".join(aliases or [])
    for p in _NAME_PATTERNS:
        if p.search(hay_name):
            return True
    desc = description or ""
    if any(a.search(desc) for a in _ANTI_PATTERNS):
        return False
    return any(p.search(desc) for p in _STRONG_DESC_PATTERNS)


async def _fetch_families(force: bool = False) -> dict | None:
    """Get the full Malpedia families dump, using the 7-day on-disk cache."""
    _CACHE_DIR.mkdir(parents=True, exist_ok=True)

    if not force and _FAMILIES_CACHE.exists():
        age = time.time() - _FAMILIES_CACHE.stat().st_mtime
        if age < _CACHE_TTL_SECS:
            try:
                return json.loads(_FAMILIES_CACHE.read_text())
            except Exception:
                pass  # cache corrupt, refetch

    log.info("[stealers/malpedia] downloading families from %s", _FAMILIES_URL)
    resp = await http_get(
        "malpedia_families", _FAMILIES_URL, timeout=120.0,
        headers={"User-Agent": "Hokage-Intel", "Accept": "application/json"},
    )
    if resp is None or resp.status_code != 200:
        # Fall back to whatever stale cache we have
        if _FAMILIES_CACHE.exists():
            try:
                return json.loads(_FAMILIES_CACHE.read_text())
            except Exception:
                return None
        log.warning("[stealers/malpedia] fetch failed (status=%s)",
                    resp.status_code if resp else "timeout")
        return None
    try:
        data = resp.json()
    except Exception as e:
        log.warning("[stealers/malpedia] JSON parse failed: %s", e)
        return None
    try:
        _FAMILIES_CACHE.write_text(json.dumps(data))
    except Exception:
        pass
    return data


def _malpedia_url(family_id: str) -> str:
    return f"https://malpedia.caad.fkie.fraunhofer.de/details/{family_id}"


async def import_stealers_from_malpedia(limit: int = 100) -> dict:
    """Pull up to `limit` infostealer families from Malpedia into our DB.

    `limit` is 1..3500. The selector in the UI exposes 50, 100, 250, 500,
    1000, 3500 — picking 3500 effectively means "all of them".

    Insert behavior:
      - INSERT OR IGNORE on family_id, so re-running with a higher limit
        just adds the newly-uncovered ones rather than re-inserting
      - category='stealer' explicitly set
      - source_dataset='malpedia'

    Returns a stats dict the UI can render directly.
    """
    stats: dict[str, Any] = {
        "limit_requested":     limit,
        "families_in_malpedia": 0,
        "stealer_candidates":   0,
        "already_present":      0,
        "newly_inserted":       0,
        "newly_inserted_names": [],
        "error":                None,
        "ingested_at":          now_iso(),
    }

    # Sanity-clamp limit
    if not isinstance(limit, int) or limit < 1:
        limit = 100
    limit = min(limit, 3500)
    stats["limit_requested"] = limit

    raw = await _fetch_families()
    if raw is None or not isinstance(raw, dict):
        stats["error"] = (
            "Couldn't download Malpedia family data. Check network access "
            "to malpedia.caad.fkie.fraunhofer.de and try again."
        )
        return stats

    stats["families_in_malpedia"] = len(raw)

    # Filter to stealers, then sort alphabetically by common_name for a
    # predictable take.
    stealer_entries: list[tuple[str, dict]] = []
    for family_id, family in raw.items():
        if not isinstance(family, dict):
            continue
        common_name = (family.get("common_name") or family_id).strip()
        aliases     = family.get("alt_names") or family.get("synonyms") or []
        description = family.get("description") or ""
        if not _looks_like_stealer(common_name, aliases, description):
            continue
        stealer_entries.append((family_id, family))

    stealer_entries.sort(key=lambda e: (e[1].get("common_name") or e[0]).lower())
    stats["stealer_candidates"] = len(stealer_entries)

    # Take only as many as the user asked for
    target = stealer_entries[:limit]
    ts = now_iso()

    with transaction() as conn:
        for family_id, family in target:
            common_name = (family.get("common_name") or family_id).strip()
            aliases     = family.get("alt_names") or family.get("synonyms") or []
            if not isinstance(aliases, list):
                aliases = []
            platform    = ""
            # Family IDs follow "<platform>.<name>" — e.g. "win.lumma", "osx.amos"
            if "." in family_id:
                platform = family_id.split(".", 1)[0]

            attribution = family.get("attribution") or []
            if not isinstance(attribution, list):
                attribution = []

            urls = family.get("urls") or []
            if not isinstance(urls, list):
                urls = []

            description = (family.get("description") or "").strip()
            updated = family.get("updated") or ""

            # Check existence
            exists = conn.execute(
                "SELECT category FROM malware_families WHERE id = ?", (family_id,),
            ).fetchone()

            if exists is None:
                conn.execute(
                    """
                    INSERT INTO malware_families
                        (id, common_name, platform, description, aliases, actors,
                         urls, malpedia_url, updated, source_dataset, category, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'malpedia', 'stealer', ?)
                    """,
                    (
                        family_id, common_name, platform, description,
                        json.dumps(aliases), json.dumps(attribution),
                        json.dumps(urls), _malpedia_url(family_id), updated, ts,
                    ),
                )
                stats["newly_inserted"] += 1
                if len(stats["newly_inserted_names"]) < 12:
                    stats["newly_inserted_names"].append(common_name)
            else:
                # Already in DB. Make sure it's tagged as stealer so it
                # shows up on /stealers (handles the case where Malpedia
                # was already imported via /actors but this row wasn't
                # categorized yet).
                stats["already_present"] += 1
                current_cat = (exists["category"] or "").strip().lower()
                if current_cat != "stealer":
                    conn.execute(
                        "UPDATE malware_families SET category = 'stealer' WHERE id = ?",
                        (family_id,),
                    )

    log.info(
        "[stealers/malpedia] %d candidates, %d newly inserted, %d already present "
        "(limit %d, full corpus %d)",
        stats["stealer_candidates"], stats["newly_inserted"], stats["already_present"],
        stats["limit_requested"], stats["families_in_malpedia"],
    )
    return stats
