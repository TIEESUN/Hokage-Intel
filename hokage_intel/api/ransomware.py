"""Ransomware analytics API — feeds the geo map and recent-victims widget."""
from __future__ import annotations

import json

from fastapi import APIRouter, Query

from ..db import get_db
from ..ingestion.ransomware import run_ransomware_ingest

router = APIRouter()


@router.post("/ransomware/refresh")
async def ransomware_refresh() -> dict:
    """Force a fresh pull from ransomware.live and return the ingest stats.

    Useful when the geo map looks empty or stale — gives the analyst a way
    to verify the pipeline is working without restarting the server.
    """
    return await run_ransomware_ingest()


@router.get("/ransomware/last-ingest")
async def ransomware_last_ingest() -> dict:
    """Return the most recent ingest stats stashed in the settings table."""
    conn = get_db()
    row = conn.execute(
        "SELECT value, updated_at FROM settings WHERE key = ?",
        ("last_ransomware_ingest",),
    ).fetchone()
    if not row or not row["value"]:
        return {"never_run": True}
    try:
        data = json.loads(row["value"])
    except Exception:
        return {"error": "could not parse stored stats"}
    data["last_run_recorded"] = row["updated_at"]
    return data


@router.get("/ransomware/geo")
async def ransomware_geo(days: int = Query(90, ge=1, le=730)) -> dict:
    """Aggregate victim count by NORMALIZED country_code (ISO-2) only.

    We deliberately ignore the raw 'country' name field for aggregation
    because that's how rows like "USA"+"US" used to fragment the choropleth.
    Only victims with a valid country_code (set by the ingester's
    `_normalize_cc`) plot on the map.

    Date filter accepts entries whose attack_date is missing too — falling
    back to ingested_at — because ransomware.live's attack_date is sparse.
    """
    conn = get_db()
    rows = conn.execute(
        """
        SELECT
          UPPER(country_code) AS cc,
          COUNT(*) AS n
        FROM ransomware_victims
        WHERE country_code IS NOT NULL
          AND length(country_code) = 2
          AND COALESCE(attack_date, discovered, ingested_at) >= datetime('now', ?)
        GROUP BY cc
        ORDER BY n DESC
        """,
        (f"-{days} days",),
    ).fetchall()
    items = [{"country_code": r["cc"], "count": int(r["n"])} for r in rows if r["cc"]]
    total = sum(x["count"] for x in items)
    return {
        "total": total,
        "countries": len(items),
        "days": days,
        "items": items,
    }


@router.get("/ransomware/recent")
async def ransomware_recent(limit: int = Query(50, ge=1, le=500)) -> dict:
    conn = get_db()
    rows = conn.execute(
        """
        SELECT id, victim, country, country_code, sector, group_name,
               attack_date, discovered, description, url
        FROM ransomware_victims
        ORDER BY COALESCE(attack_date, discovered, ingested_at) DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    return {"items": [dict(r) for r in rows]}


@router.get("/ransomware/groups")
async def ransomware_groups(days: int = Query(90, ge=1, le=730)) -> dict:
    """Top groups by victim count in the last N days."""
    conn = get_db()
    rows = conn.execute(
        """
        SELECT group_name, COUNT(*) AS n
        FROM ransomware_victims
        WHERE group_name IS NOT NULL AND group_name != ''
          AND COALESCE(attack_date, discovered, ingested_at) >= datetime('now', ?)
        GROUP BY group_name
        ORDER BY n DESC
        LIMIT 20
        """,
        (f"-{days} days",),
    ).fetchall()
    return {"items": [{"group": r["group_name"], "count": int(r["n"])} for r in rows]}


@router.get("/ransomware/sectors")
async def ransomware_sectors(days: int = Query(90, ge=1, le=730)) -> dict:
    """Top sectors hit in the last N days."""
    conn = get_db()
    rows = conn.execute(
        """
        SELECT sector, COUNT(*) AS n
        FROM ransomware_victims
        WHERE sector IS NOT NULL AND sector != ''
          AND COALESCE(attack_date, discovered, ingested_at) >= datetime('now', ?)
        GROUP BY sector
        ORDER BY n DESC
        LIMIT 15
        """,
        (f"-{days} days",),
    ).fetchall()
    return {"items": [{"sector": r["sector"], "count": int(r["n"])} for r in rows]}


@router.get("/geo/centroids")
async def geo_centroids() -> dict:
    """Country centroid coordinates for the geo map."""
    from ..config import SEED_DIR

    path = SEED_DIR / "country_centroids.json"
    if not path.exists():
        return {}
    data = json.loads(path.read_text())
    # Strip the _comment field if present
    return {k: v for k, v in data.items() if not k.startswith("_")}


@router.get("/geo/world-paths")
async def geo_world_paths() -> dict:
    """Pre-projected SVG path data for the world map.

    Outputs ~143KB of country path strings, already projected to a 1000x500
    equirectangular viewBox. Generated once at build time from Natural Earth
    1:110m boundaries (via topojson/world-atlas, MIT-licensed). The browser
    just paints these as SVG <path> elements on top of the marker layer.
    """
    from ..config import SEED_DIR

    path = SEED_DIR / "world_paths.json"
    if not path.exists():
        return {"countries": []}
    return json.loads(path.read_text())
