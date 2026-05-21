"""
Bulk C2 ingester.

Two pull functions, both write into the c2_inventory table (not family-scoped):

  pull_threatfox_bulk(days=7)
      POST https://threatfox-api.abuse.ch/api/v1/  {"query": "get_iocs", "days": N}
      ThreatFox's firehose endpoint — returns *all* recent IOCs across every
      malware family, not just the 24 families we seeded for the stealer
      encyclopedia. This is the right source for the C2 listing.

  pull_feodo_bulk()
      Refreshes the Feodo Tracker blocklist (already cached in-memory by the
      enrichment backend) and writes each entry to c2_inventory so it
      persists across process restarts and shows up in /c2 without anyone
      having to run /enrich first.

Both functions are idempotent: id = sha256(host + port + source)[:32], so
re-running just merges updates instead of duplicating rows.
"""
from __future__ import annotations

import logging
from typing import Optional

from .db import transaction
from .stealers.threatfox import _get_api_key as _abusech_key
from .utils.http import http_post
from .utils.timing import now_iso, sha256_id

log = logging.getLogger(__name__)

_THREATFOX_API = "https://threatfox-api.abuse.ch/api/v1/"


def _split_ip_port(value: str) -> tuple[str, Optional[int]]:
    """Split 'ip:port' style strings. Returns (host, port_or_None)."""
    if not value:
        return value, None
    if value.startswith("["):  # ipv6 with port: [::1]:80
        if "]:" in value:
            host, port = value.rsplit("]:", 1)
            try:
                return host[1:], int(port)
            except ValueError:
                return value, None
        return value, None
    if value.count(":") == 1:  # ipv4:port
    
        host, port = value.rsplit(":", 1)
        try:
            return host, int(port)
        except ValueError:
            return value, None
    return value, None


async def pull_threatfox_bulk(days: int = 7) -> dict:
    """Pull all recent ThreatFox IOCs (last N days) into c2_inventory.

    Returns a stats dict. Includes a 'configured' boolean so the UI can
    differentiate "no key" from "key but empty results".
    """
    stats: dict = {
        "ok":              True,
        "source":          "threatfox_bulk",
        "configured":      False,
        "days":            days,
        "rows_fetched":    0,
        "rows_inserted":   0,
        "rows_updated":    0,
        "rows_skipped":    0,    # non-host indicator types (hashes etc.)
        "error":           None,
        "ingested_at":     now_iso(),
    }

    api_key = _abusech_key()
    if not api_key:
        stats["ok"] = False
        stats["error"] = (
            "No abuse.ch Auth-Key found. Save it on /settings under "
            "'abuse.ch shared key' (one key unlocks ThreatFox, URLhaus, "
            "MalwareBazaar, YARAify)."
        )
        return stats
    stats["configured"] = True

    resp = await http_post(
        "threatfox_bulk_iocs", _THREATFOX_API,
        timeout=30.0,
        headers={
            "Auth-Key":   api_key,
            "User-Agent": "Mozilla/5.0 (Hokage-Intel) python-httpx",
        },
        json_body={"query": "get_iocs", "days": int(days)},
    )
    if resp is None:
        stats["ok"] = False
        stats["error"] = "ThreatFox unreachable (network timeout)."
        return stats
    if resp.status_code != 200:
        stats["ok"] = False
        body = (resp.text or "")[:200]
        stats["error"] = f"ThreatFox returned HTTP {resp.status_code}: {body}"
        return stats

    try:
        payload = resp.json()
    except Exception as e:
        stats["ok"] = False
        stats["error"] = f"Could not parse ThreatFox response: {e}"
        return stats

    # ThreatFox returns {"query_status": "ok" | "no_result" | ..., "data": [...]}
    status = (payload.get("query_status") or "").lower()
    if status == "illegal_auth_key":
        stats["ok"] = False
        stats["error"] = (
            "abuse.ch rejected the Auth-Key. Confirm it's correct and "
            "active at https://auth.abuse.ch/."
        )
        return stats
    if status == "no_result":
        # Not an error; just nothing in the time window
        return stats
    rows = payload.get("data") or []
    if not isinstance(rows, list):
        stats["ok"] = False
        stats["error"] = "ThreatFox response had no 'data' array."
        return stats

    stats["rows_fetched"] = len(rows)
    ts = now_iso()
    inserted = 0
    updated  = 0
    skipped  = 0

    with transaction() as conn:
        for r in rows:
            ioc_type = (r.get("ioc_type") or "").lower()
            ioc      = (r.get("ioc") or "").strip()
            if not ioc:
                continue

            # We only persist host-style IOCs to c2_inventory — hashes etc.
            # belong elsewhere. ThreatFox uses these type names:
            #   ip:port / domain / url / md5_hash / sha1_hash / sha256_hash
            if ioc_type == "ip:port":
                host, port = _split_ip_port(ioc)
                hostname = None
            elif ioc_type == "domain":
                host, port = ioc, None
                hostname = ioc
            elif ioc_type == "url":
                host, port = ioc, None
                hostname = None
            else:
                skipped += 1
                continue

            malware    = r.get("malware_printable") or r.get("malware") or None
            first_seen = r.get("first_seen") or None
            last_seen  = r.get("last_seen")  or first_seen
            confidence = r.get("confidence_level")
            try:
                confidence = int(confidence) if confidence is not None else None
            except (TypeError, ValueError):
                confidence = None
            source_ref = None
            ioc_id = r.get("id")
            if ioc_id:
                source_ref = f"https://threatfox.abuse.ch/ioc/{ioc_id}/"

            row_id = sha256_id("c2", host, str(port or ""), "threatfox_bulk")[:32]
            cur = conn.execute(
                """
                INSERT INTO c2_inventory
                    (id, host, port, hostname, malware,
                     country, asn, asn_name,
                     source, source_ref, confidence,
                     first_seen, last_seen, ingested_at)
                VALUES (?, ?, ?, ?, ?, NULL, NULL, NULL,
                        'threatfox_bulk', ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    last_seen   = COALESCE(excluded.last_seen, c2_inventory.last_seen),
                    malware     = COALESCE(excluded.malware,   c2_inventory.malware),
                    confidence  = COALESCE(excluded.confidence,c2_inventory.confidence),
                    ingested_at = excluded.ingested_at
                """,
                (row_id, host, port, hostname, malware,
                 source_ref, confidence, first_seen, last_seen, ts),
            )
            if cur.rowcount > 0:
                # SQLite reports rowcount=1 for both INSERT and the UPSERT
                # update path. We don't have a great way to distinguish here
                # without an extra SELECT — count both as "touched".
                if conn.execute(
                    "SELECT 1 FROM c2_inventory WHERE id = ? AND ingested_at = ?",
                    (row_id, ts),
                ).fetchone():
                    inserted += 1
            else:
                updated += 1

    stats["rows_inserted"] = inserted
    stats["rows_updated"]  = updated
    stats["rows_skipped"]  = skipped
    log.info(
        "[threatfox-bulk] fetched=%d inserted/upserted=%d skipped=%d (last %d days)",
        stats["rows_fetched"], inserted, skipped, days,
    )
    return stats


async def pull_feodo_bulk() -> dict:
    """Refresh Feodo Tracker blocklist + persist every entry to c2_inventory.

    The Feodo enrichment backend already pulls and caches this list in memory.
    We piggyback on that cache, then dump it into the DB so the /c2 page can
    show entries even without anyone having run /enrich first.
    """
    from .enrichment.feodo_tracker import _FeodoCache, _refresh_blocklist

    stats: dict = {
        "ok":            True,
        "source":        "feodo_tracker",
        "rows_fetched":  0,
        "rows_inserted": 0,
        "rows_updated":  0,
        "error":         None,
        "ingested_at":   now_iso(),
    }

    refreshed = await _refresh_blocklist()
    if not refreshed and not _FeodoCache.blocklist:
        stats["ok"] = False
        stats["error"] = "Feodo Tracker unreachable (network timeout)."
        return stats

    blocklist = _FeodoCache.blocklist or {}
    stats["rows_fetched"] = len(blocklist)
    ts = now_iso()
    inserted = 0
    updated  = 0

    with transaction() as conn:
        for ip, entry in blocklist.items():
            port      = entry.get("port")
            try:
                port = int(port) if port is not None else None
            except (TypeError, ValueError):
                port = None
            malware   = entry.get("malware") or None
            country   = entry.get("country") or None
            asn       = entry.get("as_number")
            try:
                asn = int(asn) if asn is not None else None
            except (TypeError, ValueError):
                asn = None
            asn_name  = entry.get("as_name") or None
            first_seen = entry.get("first_seen") or None
            last_seen  = entry.get("last_online") or first_seen
            source_ref = f"https://feodotracker.abuse.ch/browse/host/{ip}/"

            row_id = sha256_id("c2", ip, str(port or ""), "feodo_tracker")[:32]
            cur = conn.execute(
                """
                INSERT INTO c2_inventory
                    (id, host, port, hostname, malware,
                     country, asn, asn_name,
                     source, source_ref, confidence,
                     first_seen, last_seen, ingested_at)
                VALUES (?, ?, ?, NULL, ?, ?, ?, ?,
                        'feodo_tracker', ?, NULL, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    last_seen   = COALESCE(excluded.last_seen, c2_inventory.last_seen),
                    malware     = COALESCE(excluded.malware,   c2_inventory.malware),
                    country     = COALESCE(excluded.country,   c2_inventory.country),
                    asn         = COALESCE(excluded.asn,       c2_inventory.asn),
                    asn_name    = COALESCE(excluded.asn_name,  c2_inventory.asn_name),
                    ingested_at = excluded.ingested_at
                """,
                (row_id, ip, port, malware, country, asn, asn_name,
                 source_ref, first_seen, last_seen, ts),
            )
            if cur.rowcount > 0:
                inserted += 1
            else:
                updated += 1

    stats["rows_inserted"] = inserted
    stats["rows_updated"]  = updated
    log.info("[feodo-bulk] fetched=%d persisted=%d", stats["rows_fetched"], inserted)
    return stats
