"""Threat actor browse + search."""
from __future__ import annotations

import json
from typing import Any

from ..db import get_db


def _parse_json_field(value: Any, default: list | dict) -> Any:
    if not value:
        return default
    if not isinstance(value, str):
        return value
    try:
        return json.loads(value)
    except Exception:
        return default


def _row_to_actor(row) -> dict:
    d = dict(row)
    for f in ("aliases", "target_sectors", "target_countries",
              "ttps", "software", "external_refs"):
        d[f] = _parse_json_field(d.get(f), [])
    return d


def list_actors(
    q: str | None = None,
    motivation: str | None = None,
    country: str | None = None,
    limit: int = 200,
    offset: int = 0,
) -> dict:
    conn = get_db()
    where: list[str] = []
    args: list = []
    if q:
        where.append("(name LIKE ? OR aliases LIKE ? OR description LIKE ?)")
        wq = f"%{q}%"
        args.extend([wq, wq, wq])
    if motivation:
        where.append("motivation LIKE ?")
        args.append(f"%{motivation}%")
    if country:
        where.append(
            "(origin_country LIKE ? OR suspected_origin LIKE ? OR target_countries LIKE ?)"
        )
        wc = f"%{country}%"
        args.extend([wc, wc, wc])

    sql = "SELECT * FROM threat_actors"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY name ASC LIMIT ? OFFSET ?"
    args.extend([limit, offset])

    rows = conn.execute(sql, args).fetchall()

    count_sql = "SELECT COUNT(*) FROM threat_actors"
    if where:
        count_sql += " WHERE " + " AND ".join(where)
    total = int(conn.execute(count_sql, args[:-2]).fetchone()[0])

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [_row_to_actor(r) for r in rows],
    }


def get_actor(actor_id: str) -> dict | None:
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM threat_actors WHERE id = ?", (actor_id,)
    ).fetchone()
    if not row:
        return None
    actor = _row_to_actor(row)
    # Pull historical IOCs attributed to this actor (populated by OTX importer)
    ioc_rows = conn.execute(
        "SELECT * FROM actor_iocs WHERE actor_id = ? ORDER BY last_seen DESC LIMIT 500",
        (actor_id,),
    ).fetchall()
    # Attach Admiralty grade derived from the source name. Each IOC keeps its
    # original `source` field; we just add an `admiralty` dict alongside it
    # so the UI can render a grade badge without re-computing.
    from ..utils.admiralty import grade_detail
    iocs_list = []
    for r in ioc_rows:
        d = dict(r)
        d["admiralty"] = grade_detail(d.get("source"), d.get("ioc_type"))
        iocs_list.append(d)
    actor["iocs"] = iocs_list

    # Pull Malpedia per-actor extras (id, country, refs, malpedia url)
    extra = conn.execute(
        "SELECT value FROM settings WHERE key = ?",
        (f"actor_malpedia_extra:{actor_id}",),
    ).fetchone()
    if extra and extra["value"]:
        try:
            actor["malpedia_extra"] = json.loads(extra["value"])
        except Exception:
            actor["malpedia_extra"] = None
    else:
        actor["malpedia_extra"] = None

    # Pull associated malware families (Malpedia attribution)
    fam_rows = conn.execute(
        """
        SELECT mf.id, mf.common_name, mf.platform, mf.description,
               mf.aliases, mf.malpedia_url, mf.updated
          FROM actor_families af
          JOIN malware_families mf ON mf.id = af.family_id
         WHERE af.actor_id = ?
         ORDER BY mf.platform ASC, mf.common_name ASC
        """,
        (actor_id,),
    ).fetchall()
    families = []
    for r in fam_rows:
        d = dict(r)
        d["aliases"] = _parse_json_field(d.get("aliases"), [])
        families.append(d)
    actor["malware_families"] = families

    return actor


def stats() -> dict:
    conn = get_db()
    row = conn.execute(
        """
        SELECT
          (SELECT COUNT(*) FROM threat_actors) AS total,
          (SELECT COUNT(*) FROM threat_actors WHERE source_dataset LIKE '%mitre-attack%') AS mitre,
          (SELECT COUNT(*) FROM threat_actors WHERE source_dataset LIKE '%malpedia%') AS malpedia,
          (SELECT COUNT(*) FROM malware_families) AS families,
          (SELECT COUNT(*) FROM actor_families) AS actor_family_links,
          (SELECT MAX(updated_at) FROM threat_actors) AS last_updated
        """
    ).fetchone()
    return dict(row) if row else {
        "total": 0, "mitre": 0, "malpedia": 0,
        "families": 0, "actor_family_links": 0, "last_updated": None,
    }


def list_families(
    q: str | None = None,
    platform: str | None = None,
    limit: int = 200,
    offset: int = 0,
) -> dict:
    conn = get_db()
    where: list[str] = []
    args: list = []
    if q:
        where.append("(common_name LIKE ? OR aliases LIKE ? OR description LIKE ?)")
        wq = f"%{q}%"
        args.extend([wq, wq, wq])
    if platform:
        where.append("platform = ?")
        args.append(platform)

    sql = "SELECT * FROM malware_families"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY common_name ASC LIMIT ? OFFSET ?"
    args.extend([limit, offset])

    rows = conn.execute(sql, args).fetchall()

    count_sql = "SELECT COUNT(*) FROM malware_families"
    if where:
        count_sql += " WHERE " + " AND ".join(where)
    total = int(conn.execute(count_sql, args[:-2]).fetchone()[0])

    items = []
    for r in rows:
        d = dict(r)
        d["aliases"] = _parse_json_field(d.get("aliases"), [])
        d["actors"]  = _parse_json_field(d.get("actors"), [])
        d["urls"]    = _parse_json_field(d.get("urls"), [])
        items.append(d)

    return {"total": total, "limit": limit, "offset": offset, "items": items}


def get_family(family_id: str) -> dict | None:
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM malware_families WHERE id = ?", (family_id,)
    ).fetchone()
    if not row:
        return None
    d = dict(row)
    d["aliases"] = _parse_json_field(d.get("aliases"), [])
    d["actors"]  = _parse_json_field(d.get("actors"), [])
    d["urls"]    = _parse_json_field(d.get("urls"), [])

    used_by_rows = conn.execute(
        """
        SELECT ta.id, ta.name FROM actor_families af
        JOIN threat_actors ta ON ta.id = af.actor_id
        WHERE af.family_id = ?
        ORDER BY ta.name ASC
        """,
        (family_id,),
    ).fetchall()
    d["used_by"] = [dict(r) for r in used_by_rows]
    return d
