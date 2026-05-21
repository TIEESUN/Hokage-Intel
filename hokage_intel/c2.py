"""
C2 inventory aggregator.

Builds a unified, searchable inventory of Command-and-Control infrastructure
from every source we already pull:

  • Feodo Tracker — full block list (auto-refreshed in-memory by the Feodo
    enrichment backend). Provides IP / port / malware / ASN / country /
    first_seen / last_online for every active banking-trojan C2.
  • stealer_iocs (source='threatfox') — fresh C2s per malware family from
    abuse.ch ThreatFox. ip:port format preserved in the indicator string.
  • stealer_iocs (source='maltrail') — historical per-family infrastructure
    from Maltrail.
  • actor_iocs — per-APT infrastructure from MITRE/Malpedia/Maltrail/OTX.
    Only entries with type 'ipv4'/'domain'/'url' are surfaced as C2 candidates.

This is purely a READ-aggregator — it pulls from tables that other modules
already populate. No new schema, no new ingestion job. The page works
immediately on existing data.

If our local DB has nothing, Feodo Tracker alone gives ~200-500 active
banking-trojan C2s. With Maltrail/ThreatFox/Malpedia imports run, the
count typically reaches 2k-5k.
"""
from __future__ import annotations

import logging
from typing import Optional

from .db import get_db
from .utils.admiralty import grade as admiralty_grade

log = logging.getLogger(__name__)


def _split_ip_port(value: str) -> tuple[str, Optional[int]]:
    """Split 'ip:port' style strings. Returns (host, port_or_None).
    Leaves IPv6 brackets alone."""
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


async def _ensure_feodo_loaded() -> dict:
    """Trigger a Feodo blocklist refresh if needed, return the cache."""
    from .enrichment.feodo_tracker import _FeodoCache, _refresh_blocklist
    if not _FeodoCache.blocklist:
        await _refresh_blocklist()
    return _FeodoCache.blocklist or {}


async def list_c2(
    *,
    limit:    int = 100,
    offset:   int = 0,
    q:        str = "",
    malware:  str = "",
    country:  str = "",
    source:   str = "",
    hosting:  str = "",
    seen_within_days: int = 0,
) -> dict:
    """Return a paginated, filtered slice of the C2 inventory.

    Each row is normalized to:
        {
          host:         '1.2.3.4',
          port:         8080,
          hostname:     None | 'some.host',
          country:      'US',
          asn:          15169,
          hosting:      'Google LLC',
          malware:      'Lumma' | 'Emotet' | etc.,
          first_seen:   ISO8601 | None,
          last_seen:    ISO8601 | None,
          source:       'feodo_tracker' | 'threatfox' | 'maltrail' | 'otx' | 'mitre-attack',
          source_ref:   'https://...' | None,
          admiralty:    {code, color, reliability_label, ...},
          family_id:    None | 'win.lumma',  # for click-through to /stealers/<id>
          actor_id:     None | 'actor_apt28', # for click-through to /actors/<id>
        }

    Returns: {items, total, sources, malware_options, country_options}
    """
    rows: list[dict] = []
    conn = get_db()

    # =========================================================
    # 0. c2_inventory — bulk-imported data (ThreatFox firehose,
    #    persisted Feodo blocklist). This is the primary source
    #    after a user clicks "Pull fresh C2s" on the /c2 page.
    # =========================================================
    cur = conn.execute(
        """
        SELECT host, port, hostname, malware, country, asn, asn_name,
               source, source_ref, confidence, first_seen, last_seen
          FROM c2_inventory
        """
    )
    for r in cur.fetchall():
        rows.append({
            "host":       r["host"],
            "port":       r["port"],
            "hostname":   r["hostname"],
            "country":    r["country"] or "",
            "asn":        r["asn"],
            "hosting":    r["asn_name"] or "",
            "malware":    r["malware"] or "",
            "first_seen": r["first_seen"],
            "last_seen":  r["last_seen"],
            "source":     r["source"],
            "source_ref": r["source_ref"],
            "family_id":  None,
            "actor_id":   None,
        })

    # =========================================================
    # 1. Feodo Tracker — live in-memory blocklist (fallback if
    #    no one has clicked "Refresh Feodo" yet)
    # =========================================================
    feodo_cache = await _ensure_feodo_loaded()
    for ip, entry in feodo_cache.items():
        rows.append({
            "host":       ip,
            "port":       entry.get("port"),
            "hostname":   None,
            "country":    entry.get("country") or "",
            "asn":        entry.get("as_number"),
            "hosting":    entry.get("as_name") or "",
            "malware":    entry.get("malware") or "",
            "first_seen": entry.get("first_seen"),
            "last_seen":  entry.get("last_online"),
            "source":     "feodo_tracker",
            "source_ref": f"https://feodotracker.abuse.ch/browse/host/{ip}/",
            "family_id":  None,
            "actor_id":   None,
        })

    # =========================================================
    # 2. stealer_iocs — IP indicators per malware family
    # =========================================================
    # 'ip' type may include ip:port form (ThreatFox preserves that)
    # 'domain' and 'url' are also valid C2 candidates
    cur = conn.execute(
        """
        SELECT
            si.indicator,
            si.indicator_type,
            si.source,
            si.source_ref,
            si.first_seen,
            si.last_seen,
            si.confidence,
            si.family_id,
            mf.common_name AS malware_name
          FROM stealer_iocs si
          LEFT JOIN malware_families mf ON mf.id = si.family_id
         WHERE si.indicator_type IN ('ip', 'domain', 'url')
        """
    )
    for r in cur.fetchall():
        host, port = _split_ip_port(r["indicator"])
        rows.append({
            "host":       host,
            "port":       port,
            "hostname":   None if r["indicator_type"] == "ip" else r["indicator"],
            "country":    "",  # not available at this layer
            "asn":        None,
            "hosting":    "",
            "malware":    r["malware_name"] or "",
            "first_seen": r["first_seen"],
            "last_seen":  r["last_seen"],
            "source":     r["source"],
            "source_ref": r["source_ref"],
            "family_id":  r["family_id"],
            "actor_id":   None,
        })

    # =========================================================
    # 3. actor_iocs — IP/domain/URL attributed to threat actors
    # =========================================================
    cur = conn.execute(
        """
        SELECT
            ai.ioc_value,
            ai.ioc_type,
            ai.source,
            ai.source_ref,
            ai.first_seen,
            ai.last_seen,
            ai.confidence,
            ai.actor_id,
            ta.name AS actor_name
          FROM actor_iocs ai
          LEFT JOIN threat_actors ta ON ta.id = ai.actor_id
         WHERE ai.ioc_type IN ('ipv4', 'ipv6', 'domain', 'url')
        """
    )
    for r in cur.fetchall():
        host, port = _split_ip_port(r["ioc_value"])
        rows.append({
            "host":       host,
            "port":       port,
            "hostname":   None if r["ioc_type"] in ("ipv4", "ipv6") else r["ioc_value"],
            "country":    "",
            "asn":        None,
            "hosting":    "",
            # No malware family attribution at this layer — but the actor is named
            "malware":    f"({r['actor_name']})" if r["actor_name"] else "",
            "first_seen": r["first_seen"],
            "last_seen":  r["last_seen"],
            "source":     r["source"] or "actor_iocs",
            "source_ref": r["source_ref"],
            "family_id":  None,
            "actor_id":   r["actor_id"],
        })

    # =========================================================
    # Filters
    # =========================================================
    qlow = q.lower().strip()
    mlow = malware.lower().strip()
    clow = country.lower().strip()
    slow = source.lower().strip()
    hlow = hosting.lower().strip()

    def matches(row: dict) -> bool:
        if qlow:
            blob = " ".join(str(v or "").lower() for v in (
                row["host"], row["hostname"], row["malware"], row["hosting"], row["source"]
            ))
            if qlow not in blob:
                return False
        if mlow and mlow not in (row["malware"] or "").lower():
            return False
        if clow and clow != (row["country"] or "").lower():
            return False
        if slow and slow != (row["source"] or "").lower():
            return False
        if hlow and hlow not in (row["hosting"] or "").lower():
            return False
        return True

    filtered = [r for r in rows if matches(r)]

    # =========================================================
    # Dedupe — same host across sources should collapse to one row,
    # but we keep ALL sources' provenance so the user knows what
    # backed the listing. Group by (host, port).
    # =========================================================
    by_key: dict[tuple, dict] = {}
    for row in filtered:
        key = (row["host"], row["port"])
        if key not in by_key:
            by_key[key] = {**row, "sources": [row["source"]]}
            continue
        existing = by_key[key]
        # Add source to provenance list, prefer non-empty fields
        if row["source"] not in existing["sources"]:
            existing["sources"].append(row["source"])
        for field in ("hostname", "country", "asn", "hosting", "malware"):
            if not existing.get(field) and row.get(field):
                existing[field] = row[field]
        # Keep the earliest first_seen and latest last_seen
        if row.get("first_seen") and (not existing.get("first_seen")
                                       or row["first_seen"] < existing["first_seen"]):
            existing["first_seen"] = row["first_seen"]
        if row.get("last_seen") and (not existing.get("last_seen")
                                      or row["last_seen"] > existing["last_seen"]):
            existing["last_seen"] = row["last_seen"]
        # Carry family/actor refs if newly known
        for field in ("family_id", "actor_id"):
            if not existing.get(field) and row.get(field):
                existing[field] = row[field]

    merged = list(by_key.values())

    # Attach Admiralty grade (use the strongest source for the calculation)
    _src_strength = {
        "feodo_tracker": 1, "threatfox": 1, "abusech": 1, "urlhaus": 1,
        "malware_bazaar": 1, "yaraify": 1,
        "mitre-attack": 2, "malpedia": 2, "cisa": 2,
        "maltrail": 3, "intezer": 3,
        "alienvault_otx": 4, "otx": 4, "actor_iocs": 4, "rss": 5, "html": 5,
    }
    for r in merged:
        best = sorted(r["sources"], key=lambda s: _src_strength.get(s, 9))[0]
        # All hosts go through the ipv4 baseline (D4 cap) — that's the book's
        # default for IPs regardless of source quality
        adm_type = "ipv4" if not r.get("hostname") or r.get("hostname") == r["host"] else "domain"
        r["admiralty"] = admiralty_grade(ioc_type=adm_type, source=best)
        r["best_source"] = best

    # =========================================================
    # Sort: most-recently-seen first, then by malware presence
    # =========================================================
    def sort_key(r: dict):
        return (
            r.get("last_seen") or "",
            1 if r.get("malware") else 0,
            -len(r.get("sources", [])),
        )
    merged.sort(key=sort_key, reverse=True)

    # Compute filter facets BEFORE pagination so the dropdowns show real options
    malware_counts: dict[str, int] = {}
    country_counts: dict[str, int] = {}
    source_counts:  dict[str, int] = {}
    hosting_counts: dict[str, int] = {}
    for r in merged:
        if r.get("malware"):
            malware_counts[r["malware"]] = malware_counts.get(r["malware"], 0) + 1
        if r.get("country"):
            country_counts[r["country"]] = country_counts.get(r["country"], 0) + 1
        for s in r.get("sources", []):
            source_counts[s] = source_counts.get(s, 0) + 1
        if r.get("hosting"):
            hosting_counts[r["hosting"]] = hosting_counts.get(r["hosting"], 0) + 1

    total = len(merged)
    page = merged[offset : offset + limit]

    return {
        "items":           page,
        "total":           total,
        "offset":          offset,
        "limit":           limit,
        "malware_options": sorted(malware_counts.items(), key=lambda x: -x[1])[:50],
        "country_options": sorted(country_counts.items(), key=lambda x: -x[1])[:50],
        "source_options":  sorted(source_counts.items(),  key=lambda x: -x[1]),
        "hosting_options": sorted(hosting_counts.items(), key=lambda x: -x[1])[:30],
    }


async def stats() -> dict:
    """High-level stats for the C2 page header.
    Returns the breakdown by source (which is mostly all we can show without
    a full walk of the merged dataset)."""
    data = await list_c2(limit=10_000, offset=0)
    return {
        "total":          data["total"],
        "by_source":      dict(data["source_options"]),
        "by_malware_top": data["malware_options"][:10],
        "by_country_top": data["country_options"][:10],
    }
