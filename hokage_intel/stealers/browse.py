"""
Read-side queries for the stealer encyclopedia.

We never write from this module — write paths live in maltrail.py and
threatfox.py. This module is purely the data-access layer that the API
endpoints call to render the encyclopedia pages.
"""
from __future__ import annotations

import json
import sqlite3
from typing import Any

from ..db import get_db
from .seed import STEALER_FAMILIES


def _row_to_family(row: sqlite3.Row, ioc_counts: dict[str, dict[str, int]]) -> dict:
    """Convert a DB row into a UI-friendly dict, attaching IOC counts."""
    fid = row["id"]
    counts = ioc_counts.get(fid, {})
    aliases_raw = row["aliases"] or "[]"
    try:
        aliases = json.loads(aliases_raw)
        if not isinstance(aliases, list):
            aliases = []
    except (json.JSONDecodeError, TypeError):
        aliases = []
    return {
        "id":             fid,
        "common_name":    row["common_name"],
        "platform":       row["platform"] or "",
        "aliases":        aliases,
        "category":       row["category"] or "",
        "malpedia_url":   row["malpedia_url"] or "",
        "description":    row["description"] or "",
        "updated_at":     row["updated_at"],
        "ioc_counts":     counts,
        "total_iocs":     sum(counts.values()),
    }


def _build_ioc_count_map() -> dict[str, dict[str, int]]:
    """One pass to build {family_id: {indicator_type: count}}."""
    conn = get_db()
    rows = conn.execute(
        "SELECT family_id, indicator_type, COUNT(*) AS n "
        "FROM stealer_iocs GROUP BY family_id, indicator_type"
    ).fetchall()
    out: dict[str, dict[str, int]] = {}
    for r in rows:
        out.setdefault(r["family_id"], {})[r["indicator_type"]] = r["n"]
    return out


def _ensure_seeds_present() -> None:
    """Idempotently make sure every seeded stealer family has a row in
    malware_families. Called from list_stealers AND get_stealer so a direct
    visit to /stealers/win.lumma works even if the user never hit /stealers
    first.
    """
    conn = get_db()
    ts_placeholder = "1970-01-01T00:00:00+00:00"
    with conn:
        for f in STEALER_FAMILIES:
            conn.execute(
                """
                INSERT OR IGNORE INTO malware_families
                    (id, common_name, platform, description, aliases, actors,
                     urls, malpedia_url, updated, source_dataset, category, updated_at)
                VALUES (?, ?, ?, ?, ?, '[]', '[]', '', '', 'seed', 'stealer', ?)
                """,
                (
                    f["id"],
                    f["common_name"],
                    ",".join(f.get("platforms", [])),
                    f.get("short_desc", ""),
                    json.dumps(f.get("aliases", [])),
                    ts_placeholder,
                ),
            )
            conn.execute(
                "UPDATE malware_families SET category = 'stealer' "
                "WHERE id = ? AND (category IS NULL OR category = '')",
                (f["id"],),
            )


def list_stealers(q: str = "", limit: int = 100, offset: int = 0) -> dict[str, Any]:
    """List stealer families (filtered by name/alias if `q` is set).

    A family appears here if it's either:
      (a) one of our seeded entries in STEALER_FAMILIES, OR
      (b) tagged with category='stealer' in malware_families (Malpedia import)
    """
    conn = get_db()
    seeded_ids = {f["id"] for f in STEALER_FAMILIES}
    _ensure_seeds_present()

    # Build the query — include families that are either seeded OR tagged
    # category='stealer' (from Malpedia enrichment).
    where_parts = ["(id IN ({}) OR LOWER(COALESCE(category,'')) = 'stealer')".format(
        ",".join(["?"] * len(seeded_ids))
    )]
    params: list[Any] = list(seeded_ids)
    if q:
        where_parts.append(
            "(LOWER(common_name) LIKE ? OR LOWER(aliases) LIKE ? OR LOWER(id) LIKE ?)"
        )
        pat = f"%{q.lower()}%"
        params.extend([pat, pat, pat])

    where_sql = " AND ".join(where_parts)
    total = conn.execute(
        f"SELECT COUNT(*) FROM malware_families WHERE {where_sql}", params
    ).fetchone()[0]

    rows = conn.execute(
        f"SELECT * FROM malware_families WHERE {where_sql} "
        f"ORDER BY common_name COLLATE NOCASE LIMIT ? OFFSET ?",
        params + [limit, offset],
    ).fetchall()

    counts = _build_ioc_count_map()
    items = [_row_to_family(r, counts) for r in rows]

    return {"items": items, "total": total, "offset": offset, "limit": limit}


def get_stealer(family_id: str) -> dict[str, Any] | None:
    """Return full detail for one family, including its IOC lists grouped by
    type. Returns None if not found."""
    conn = get_db()
    _ensure_seeds_present()  # so direct visits to /stealers/win.lumma work
    row = conn.execute(
        "SELECT * FROM malware_families WHERE id = ?", (family_id,)
    ).fetchone()
    if not row:
        return None

    counts = _build_ioc_count_map()
    family = _row_to_family(row, counts)

    # Pull all IOCs for this family, grouped by type. Keep per-source
    # attribution so the UI can tag each indicator.
    iocs_by_type: dict[str, list[dict[str, Any]]] = {}
    ioc_rows = conn.execute(
        "SELECT indicator, indicator_type, source, source_ref, confidence, "
        "first_seen, last_seen, ingested_at "
        "FROM stealer_iocs WHERE family_id = ? "
        "ORDER BY indicator_type, ingested_at DESC, indicator ASC",
        (family_id,),
    ).fetchall()
    from ..utils.admiralty import grade_detail
    for r in ioc_rows:
        t = r["indicator_type"]
        # stealer schema uses 'ip'/'domain'/'url'/'hash_md5'/'hash_sha256'
        # — map to canonical types for admiralty baseline lookup
        adm_type = {"hash_md5": "md5", "hash_sha1": "sha1", "hash_sha256": "sha256"}.get(t, t)
        iocs_by_type.setdefault(t, []).append({
            "indicator":   r["indicator"],
            "source":      r["source"],
            "source_ref":  r["source_ref"],
            "confidence":  r["confidence"],
            "first_seen":  r["first_seen"],
            "last_seen":   r["last_seen"],
            "ingested_at": r["ingested_at"],
            "admiralty":   grade_detail(r["source"], adm_type),
        })

    # Pull the seed entry (if any) for the short_desc fallback
    seed = next((s for s in STEALER_FAMILIES if s["id"] == family_id), None)
    family["seed_description"] = seed.get("short_desc") if seed else ""
    family["iocs_by_type"] = iocs_by_type

    return family


def stealer_stats() -> dict[str, Any]:
    """Overall counts: total families, total IOCs, breakdown by source."""
    conn = get_db()
    families = conn.execute(
        "SELECT COUNT(*) FROM malware_families "
        "WHERE id IN ({}) OR LOWER(COALESCE(category,'')) = 'stealer'".format(
            ",".join(["?"] * len(STEALER_FAMILIES))
        ),
        [f["id"] for f in STEALER_FAMILIES],
    ).fetchone()[0]

    rows = conn.execute(
        "SELECT source, indicator_type, COUNT(*) AS n FROM stealer_iocs "
        "GROUP BY source, indicator_type"
    ).fetchall()
    by_source: dict[str, int] = {}
    by_type: dict[str, int] = {}
    total = 0
    for r in rows:
        by_source[r["source"]] = by_source.get(r["source"], 0) + r["n"]
        by_type[r["indicator_type"]] = by_type.get(r["indicator_type"], 0) + r["n"]
        total += r["n"]
    return {
        "families":  families,
        "total":     total,
        "by_source": by_source,
        "by_type":   by_type,
    }
