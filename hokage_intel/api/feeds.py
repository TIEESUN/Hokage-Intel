"""Feeds API: list and filter ingested items."""
from __future__ import annotations

from fastapi import APIRouter, Query

from ..db import get_db
from ..ingestion.rss import run_rss_ingest

router = APIRouter()


@router.get("/feeds")
async def list_feeds(
    severity: str | None = Query(None),
    source: str | None = Query(None),
    q: str | None = Query(None),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> dict:
    conn = get_db()
    where = []
    args: list = []
    if severity and severity != "all":
        where.append("severity = ?")
        args.append(severity)
    if source:
        where.append("source_id = ?")
        args.append(source)
    if q:
        where.append("(title LIKE ? OR content LIKE ?)")
        args.append(f"%{q}%")
        args.append(f"%{q}%")

    sql = "SELECT * FROM feeds"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY ingested_at DESC LIMIT ? OFFSET ?"
    args.extend([limit, offset])

    rows = conn.execute(sql, args).fetchall()

    count_sql = "SELECT COUNT(*) FROM feeds"
    if where:
        count_sql += " WHERE " + " AND ".join(where)
    total = int(conn.execute(count_sql, args[:-2]).fetchone()[0])

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [dict(r) for r in rows],
    }


@router.post("/feeds/refresh")
async def refresh_feeds() -> dict:
    """Trigger an immediate RSS ingest run."""
    stats = await run_rss_ingest()
    return {
        "runs": stats,
        "totals": {
            "fetched": sum(s.get("fetched", 0) for s in stats),
            "new": sum(s.get("new", 0) for s in stats),
            "iocs": sum(s.get("iocs", 0) for s in stats),
            "errors": [s for s in stats if s.get("error")],
        },
    }
