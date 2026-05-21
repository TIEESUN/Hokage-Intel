"""
ThreatFox (abuse.ch) live IOC ingester.

ThreatFox exposes a community API that lets us query IOCs by malware family
(matching the Malpedia identifier scheme, e.g. "win.lumma"). We use this
to pull *fresh* indicators — anything seen in the last 6 months, since
they expire older entries to avoid false positives on rotated cloud IPs.

API: https://threatfox.abuse.ch/api/
Auth: requires an Auth-Key header. Free to obtain from auth.abuse.ch.
      We read it from the settings table under key 'threatfox_api_key'.
      If absent, this ingester is a no-op and we just rely on Maltrail.

Endpoint we use: POST https://threatfox-api.abuse.ch/api/v1/
Body:           {"query": "malwareinfo", "malware": "win.lumma"}

Returns IOCs with these useful fields:
    ioc                  - the actual indicator
    ioc_type             - 'domain' / 'ip:port' / 'url' / 'md5_hash' / etc.
    malware_printable    - human-readable family name
    malware_alias        - comma-separated aliases
    confidence_level     - 0-100
    first_seen           - ISO timestamp
    reference            - source URL
"""
from __future__ import annotations

import json
import logging
from typing import Any

from ..db import transaction, get_db
from ..utils.http import http_post
from ..utils.timing import now_iso, sha256_id
from .seed import STEALER_FAMILIES

log = logging.getLogger(__name__)

_THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"

# ThreatFox ioc_type values map to our normalized indicator_type values
_TYPE_MAP = {
    "domain":          "domain",
    "url":             "url",
    "ip:port":         "ip",       # we keep the :port suffix in the value
    "md5_hash":        "hash_md5",
    "sha1_hash":       "hash_sha1",
    "sha256_hash":     "hash_sha256",
}


def _get_api_key() -> str | None:
    """Resolve the abuse.ch Auth-Key.

    abuse.ch unified auth across ThreatFox / URLhaus / MalwareBazaar /
    Feodo Tracker / YARAify — one key works for all of them. So we look in
    every slot where the user might have stored it.

    Lookup order:
      1. api_keys.threatfox      (their per-tool slot)
      2. api_keys.abusech        (the "shared key" slot, if present)
      3. api_keys.urlhaus / malware_bazaar / yaraify (other abuse.ch slots)
      4. settings.threatfox_api_key (legacy)
      5. settings.abusech_api_key   (legacy)
    """
    conn = get_db()

    # api_keys can hold the key under any of these tool names — all
    # equivalent since abuse.ch uses one Auth-Key across their services.
    for tool in ("threatfox", "abusech", "urlhaus", "malware_bazaar", "yaraify"):
        row = conn.execute(
            "SELECT key_value FROM api_keys WHERE tool = ? AND valid = 1",
            (tool,),
        ).fetchone()
        if row and (row["key_value"] or "").strip():
            return row["key_value"].strip()

    # Legacy explicit overrides in the settings table
    for k in ("threatfox_api_key", "abusech_api_key"):
        row = conn.execute(
            "SELECT value FROM settings WHERE key = ?", (k,)
        ).fetchone()
        if row and (row["value"] or "").strip():
            return row["value"].strip()

    return None


def is_configured() -> bool:
    return _get_api_key() is not None


async def _query_family(api_key: str, malware_query: str) -> tuple[list[dict] | None, str | None]:
    """Hit ThreatFox's malwareinfo endpoint for one family.

    Returns:
        (data_list, None)         — success (data_list may be [])
        (None, error_description) — failure, error_description is a short
                                    human-readable reason caller can surface
    """
    resp = await http_post(
        "threatfox_malware_query", _THREATFOX_URL,
        timeout=20.0,
        headers={
            "Auth-Key": api_key,
            "User-Agent": "Mozilla/5.0 (Hokage-Intel) python-httpx",
        },
        json_body={"query": "malwareinfo", "malware": malware_query},
    )
    if resp is None:
        return None, "network timeout / unreachable"
    if resp.status_code != 200:
        # Capture a short body snippet so the user can debug
        body = (resp.text or "")[:120].replace("\n", " ")
        log.warning("[threatfox] HTTP %d for %s — %s", resp.status_code, malware_query, body)
        return None, f"HTTP {resp.status_code}: {body}"
    try:
        payload = resp.json()
    except Exception as e:
        log.warning("[threatfox] parse error for %s: %s", malware_query, e)
        return None, f"parse error: {e}"
    qstatus = payload.get("query_status")
    if qstatus == "ok":
        data = payload.get("data")
        if not isinstance(data, list):
            return [], None
        return data, None
    if qstatus in ("no_result", "no_results"):
        return [], None
    # Specific known statuses we want to surface cleanly
    if qstatus in ("invalid_auth_key", "unauthorized"):
        log.warning("[threatfox] invalid_auth_key for %s", malware_query)
        return None, "AUTH_KEY_INVALID"  # special sentinel handled by caller
    log.warning("[threatfox] non-ok status for %s: %s", malware_query, qstatus)
    return None, f"abuse.ch status: {qstatus}"


async def import_threatfox() -> dict:
    """Pull live IOCs from ThreatFox for every seeded family.

    No-op if no API key is configured — that's the expected default state
    for fresh installs.
    """
    stats = {
        "configured":          False,
        "families_processed":  0,
        "families_with_iocs":  0,
        "queries_failed":      0,
        "indicators_total":    0,
        "indicators_new":      0,
        "indicators_skipped":  0,  # unrecognized ioc_type
        "ingested_at":         now_iso(),
    }

    api_key = _get_api_key()
    if not api_key:
        log.info("[threatfox] no abuse.ch Auth-Key found — skipping. "
                 "Save it on /settings under 'abuse.ch shared key'.")
        stats["error"] = (
            "No abuse.ch Auth-Key found. Save it on /settings under "
            "'abuse.ch shared key' (the same key unlocks URLhaus, "
            "MalwareBazaar, and YARAify too)."
        )
        return stats
    stats["configured"] = True
    stats["error_samples"] = []  # collect up to 5 distinct error reasons
    ts = now_iso()

    for family in STEALER_FAMILIES:
        stats["families_processed"] += 1
        family_id = family["id"]
        malware_q = family.get("threatfox_q") or family_id
        rows, err = await _query_family(api_key, malware_q)

        if err == "AUTH_KEY_INVALID":
            # Don't keep hammering the API if the key is rejected — stop
            # immediately and surface the issue cleanly.
            stats["error"] = (
                "abuse.ch rejected the Auth-Key. Confirm it's correct and "
                "active at https://auth.abuse.ch/ (the same key works for "
                "ThreatFox, URLhaus, MalwareBazaar, YARAify). If you just "
                "registered, the key can take a few minutes to activate."
            )
            log.error("[threatfox] auth key rejected — aborting import")
            return stats

        if rows is None:
            stats["queries_failed"] += 1
            # Keep a few error samples so we can debug if everything fails
            if err and len(stats["error_samples"]) < 5 and err not in stats["error_samples"]:
                stats["error_samples"].append(err)
            continue
        if not rows:
            continue
        stats["families_with_iocs"] += 1

        new_for_family = 0
        with transaction() as conn:
            for r in rows:
                ioc_type_tf = (r.get("ioc_type") or "").lower()
                ind_type = _TYPE_MAP.get(ioc_type_tf)
                if ind_type is None:
                    stats["indicators_skipped"] += 1
                    continue
                indicator = (r.get("ioc") or "").strip()
                if not indicator:
                    continue
                row_id = sha256_id(
                    "stealer_ioc",
                    family_id,
                    indicator,
                    ind_type,
                    "threatfox",
                )[:32]
                # Confidence comes back as an int 0-100 in their schema.
                try:
                    conf = int(r.get("confidence_level") or 0)
                except (TypeError, ValueError):
                    conf = None
                # An existing row from maltrail for the same indicator
                # shouldn't be overwritten — we want each *source* to have
                # its own row so users can see provenance. PK is sha256 of
                # (family + indicator + type + source) so they coexist.
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO stealer_iocs
                        (id, family_id, indicator, indicator_type,
                         source, source_ref, confidence, first_seen, last_seen, ingested_at)
                    VALUES (?, ?, ?, ?, 'threatfox', ?, ?, ?, ?, ?)
                    """,
                    (
                        row_id, family_id, indicator, ind_type,
                        r.get("reference"), conf,
                        r.get("first_seen"), r.get("last_seen"),
                        ts,
                    ),
                )
                if cur.rowcount > 0:
                    new_for_family += 1
                stats["indicators_total"] += 1
        stats["indicators_new"] += new_for_family

    log.info(
        "[threatfox] processed %d families, %d with IOCs, %d queries failed, "
        "%d indicators (%d new, %d skipped types)",
        stats["families_processed"],
        stats["families_with_iocs"],
        stats["queries_failed"],
        stats["indicators_total"],
        stats["indicators_new"],
        stats["indicators_skipped"],
    )
    return stats
