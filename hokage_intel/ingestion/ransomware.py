"""
Ransomware.live victims ingester.

Pulls the victims dataset and inserts unique rows into ransomware_victims.

DATA SOURCE STRATEGY:
We use ransomware.live's static data publishing endpoint as our PRIMARY
source (https://data.ransomware.live/victims.json). The site also exposes
a v2 REST API at api.ransomware.live/v2 but in practice that host has been
returning 301 redirects to www.ransomware.live for non-browser clients,
where the API path doesn't exist (404). The static dump avoids that
routing fragility entirely — it's just a flat JSON file.

The static dump and the v2 API expose the same dataset / field shape per
the official apidocs (https://www.ransomware.live/apidocs):
    victim, group, attackdate, country (ISO-2), activity, infostealer, ...

We fall back to the v2 API only if the static dump can't be fetched.

THREE FIXES vs older versions:

1.  Source change. data.ransomware.live/victims.json is more reliable than
    api.ransomware.live/v2/recentvictims for unauthenticated clients.

2.  Country normalization. The dataset emits a mix of ISO-2 codes ("US"),
    country names ("United States"), and odd variants ("UK", "USA",
    "Russia") across different victim entries. Without normalizing, those
    rows silently disappear from the geo map because the centroid file
    only knows ISO-2.

3.  Last-ingest stats are persisted to the settings table under the key
    `last_ransomware_ingest` so the dashboard can surface what actually
    happened on the most recent pull — counts of new/dropped/total + the
    breakdown of why entries were dropped.
"""
from __future__ import annotations

import json
import logging

from ..db import transaction
from ..utils.http import http_get
from ..utils.timing import now_iso, sha256_id

log = logging.getLogger(__name__)


# Primary: static data dump — flat JSON, no auth, no redirect fragility.
# Fallback: v2 REST API (only used if the dump can't be fetched).
_FEED_PRIMARY  = "https://data.ransomware.live/victims.json"
_FEED_FALLBACK = "https://api.ransomware.live/v2/recentvictims"


# Country-name → ISO-2 mapping. Covers the variants ransomware.live actually
# emits in the wild. Keys are lowercased for case-insensitive matching.
_COUNTRY_NAME_TO_CC: dict[str, str] = {
    # Common variants
    "usa": "US", "u.s.a.": "US", "u.s.": "US",
    "united states": "US", "united states of america": "US", "america": "US",
    "uk": "GB", "u.k.": "GB", "united kingdom": "GB", "great britain": "GB", "britain": "GB", "england": "GB",
    "russia": "RU", "russian federation": "RU",
    "south korea": "KR", "korea, south": "KR", "korea south": "KR", "republic of korea": "KR",
    "north korea": "KP", "korea, north": "KP", "korea north": "KP",
    "uae": "AE", "u.a.e.": "AE", "united arab emirates": "AE",
    "ksa": "SA", "saudi arabia": "SA",
    # Whole-word lookups for everything in our centroid file
    "canada": "CA", "mexico": "MX",
    "brazil": "BR", "argentina": "AR", "chile": "CL", "colombia": "CO",
    "peru": "PE", "venezuela": "VE",
    "france": "FR", "germany": "DE", "italy": "IT", "spain": "ES",
    "portugal": "PT", "netherlands": "NL", "belgium": "BE", "switzerland": "CH",
    "austria": "AT", "sweden": "SE", "norway": "NO", "denmark": "DK",
    "finland": "FI", "iceland": "IS", "ireland": "IE", "poland": "PL",
    "czechia": "CZ", "czech republic": "CZ", "slovakia": "SK", "hungary": "HU",
    "romania": "RO", "bulgaria": "BG", "greece": "GR",
    "ukraine": "UA", "belarus": "BY", "turkey": "TR", "türkiye": "TR",
    "israel": "IL", "qatar": "QA", "egypt": "EG",
    "south africa": "ZA", "nigeria": "NG", "kenya": "KE",
    "morocco": "MA", "algeria": "DZ", "tunisia": "TN",
    "india": "IN", "pakistan": "PK", "bangladesh": "BD",
    "china": "CN", "people's republic of china": "CN", "prc": "CN",
    "japan": "JP", "taiwan": "TW", "republic of china": "TW",
    "hong kong": "HK", "singapore": "SG", "malaysia": "MY",
    "thailand": "TH", "vietnam": "VN", "viet nam": "VN",
    "indonesia": "ID", "philippines": "PH", "the philippines": "PH",
    "australia": "AU", "new zealand": "NZ",
}


def _normalize_cc(country: str | None, country_code: str | None) -> tuple[str | None, str]:
    """Return (normalized 2-letter ISO code, drop_reason).

    drop_reason is empty string on success, or one of:
      'no_country'      — both fields blank
      'unknown_country' — country given but couldn't map to ISO-2
    """
    # Prefer an explicit country_code if it's already 2 letters
    if country_code and isinstance(country_code, str):
        cc = country_code.strip().upper()
        if len(cc) == 2 and cc.isalpha():
            return cc, ""
    # Fall through to country name lookup
    if not country:
        return None, "no_country"
    name = country.strip().lower()
    if not name:
        return None, "no_country"
    if name in _COUNTRY_NAME_TO_CC:
        return _COUNTRY_NAME_TO_CC[name], ""
    # Sometimes the field already has a 2-letter code in the name slot
    if len(name) == 2 and name.isalpha():
        return name.upper(), ""
    return None, "unknown_country"


async def _fetch_victims(stats: dict) -> tuple[list | None, str | None]:
    """Fetch the victims list from data.ransomware.live (preferred) with a
    fallback to the v2 API. Returns (items, source_used) on success,
    (None, None) on failure. Mutates `stats` to record which source paid off
    and any failure breadcrumbs.
    """
    headers = {
        "User-Agent": "Mozilla/5.0 (Hokage-Intel; +https://github.com/anthropics) python-httpx",
        "Accept": "application/json",
    }

    # --- 1) primary: static data dump --------------------------------------
    resp = await http_get("ransomware_ingest", _FEED_PRIMARY, timeout=60.0, headers=headers)
    if resp is not None and resp.status_code == 200:
        try:
            data = resp.json()
            if isinstance(data, list):
                return data, _FEED_PRIMARY
            # data.ransomware.live is supposed to be a flat list; if it
            # comes back wrapped, unwrap a likely "victims" key.
            if isinstance(data, dict):
                for k in ("victims", "items", "data"):
                    if isinstance(data.get(k), list):
                        return data[k], _FEED_PRIMARY
        except Exception as e:
            stats["primary_error"] = f"parse: {e}"
    else:
        if resp is None:
            stats["primary_error"] = "timeout"
        else:
            snippet = (resp.text or "")[:120].replace("\n", " ")
            stats["primary_error"] = f"HTTP {resp.status_code} — {snippet}"

    # --- 2) fallback: v2 API -----------------------------------------------
    resp = await http_get("ransomware_ingest_fb", _FEED_FALLBACK, timeout=30.0, headers=headers)
    if resp is None:
        stats["error"] = (
            f"Both sources failed. Primary: {stats.get('primary_error', '?')}. Fallback: timeout."
        )
        return None, None
    if resp.status_code != 200:
        snippet = (resp.text or "")[:120].replace("\n", " ")
        stats["error"] = (
            f"Both sources failed. Primary: {stats.get('primary_error', '?')}. "
            f"Fallback: HTTP {resp.status_code} from {resp.url} — {snippet}"
        )
        return None, None
    try:
        data = resp.json()
    except Exception as e:
        stats["error"] = (
            f"Both sources failed. Primary: {stats.get('primary_error', '?')}. "
            f"Fallback parse: {e}"
        )
        return None, None
    if not isinstance(data, list):
        stats["error"] = (
            f"Both sources failed. Primary: {stats.get('primary_error', '?')}. "
            f"Fallback returned non-list payload."
        )
        return None, None
    return data, _FEED_FALLBACK


async def run_ransomware_ingest() -> dict:
    stats = {
        "fetched": 0, "new": 0, "dropped": 0,
        "drop_reasons": {}, "error": None,
        "source": None,
        "ingested_at": now_iso(),
    }

    items, source = await _fetch_victims(stats)
    if items is None:
        _persist_stats(stats)
        return stats
    stats["source"] = source

    stats["fetched"] = len(items)
    ts = now_iso()
    new_count = 0
    drop_count = 0
    drop_reasons: dict[str, int] = {}

    with transaction() as conn:
        for v in items:
            # Field names per https://www.ransomware.live/apidocs (v2):
            #   victim, group, attackdate, country (already ISO-2),
            #   activity, infostealer, press, updates
            # Older docs / mirrored datasets sometimes use group_name and
            # country_code — we accept either for robustness.
            victim_name = v.get("victim") or ""
            group       = v.get("group") or v.get("group_name") or ""
            attackdate  = v.get("attackdate") or v.get("attack_date")
            discovered  = v.get("discovered")
            country_raw = v.get("country")  # per docs this IS the ISO-2 code
            cc_raw      = v.get("country_code")  # legacy/mirror field

            vid = sha256_id(
                "ransom",
                str(victim_name),
                str(group),
                str(discovered or attackdate or ""),
            )[:32]

            existing = conn.execute(
                "SELECT 1 FROM ransomware_victims WHERE id = ?", (vid,)
            ).fetchone()
            if existing:
                continue

            cc, drop_reason = _normalize_cc(country_raw, cc_raw)

            # Insert even rows with no country — better than losing data.
            if drop_reason:
                drop_count += 1
                drop_reasons[drop_reason] = drop_reasons.get(drop_reason, 0) + 1

            conn.execute(
                """
                INSERT INTO ransomware_victims
                  (id, victim, country, country_code, sector, group_name,
                   attack_date, discovered, description, url, ingested_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    vid,
                    victim_name,
                    country_raw,                     # display
                    cc,                              # normalized ISO-2 or NULL
                    v.get("activity") or v.get("sector"),
                    group,                           # use "group" field per v2 docs
                    attackdate,
                    discovered,
                    (v.get("description") or "")[:1000],
                    v.get("url") or v.get("post_url"),
                    ts,
                ),
            )
            new_count += 1

    stats["new"] = new_count
    stats["dropped"] = drop_count
    stats["drop_reasons"] = drop_reasons
    _persist_stats(stats)
    return stats


def _persist_stats(stats: dict) -> None:
    """Save the latest ingest stats blob into settings so the dashboard can
    surface it. Best-effort — never raises."""
    try:
        with transaction() as conn:
            conn.execute(
                """
                INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                  value = excluded.value, updated_at = excluded.updated_at
                """,
                ("last_ransomware_ingest", json.dumps(stats), now_iso()),
            )
    except Exception as e:
        log.warning("Could not persist ransomware stats: %s", e)
