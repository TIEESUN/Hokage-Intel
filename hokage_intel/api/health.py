"""Health, version, basic stats."""
from __future__ import annotations

from fastapi import APIRouter

from .. import __version__
from ..db import get_db

router = APIRouter()


@router.get("/health")
async def health() -> dict:
    return {"status": "ok", "version": __version__}


@router.get("/stats")
async def stats() -> dict:
    """Top-level counts for the dashboard."""
    conn = get_db()

    def count(sql: str, args: tuple = ()) -> int:
        row = conn.execute(sql, args).fetchone()
        return int(row[0]) if row else 0

    sev_rows = conn.execute(
        "SELECT severity, COUNT(*) as n FROM iocs GROUP BY severity"
    ).fetchall()
    severity_breakdown = {r["severity"]: int(r["n"]) for r in sev_rows}

    type_rows = conn.execute(
        "SELECT type, COUNT(*) as n FROM iocs GROUP BY type ORDER BY n DESC LIMIT 12"
    ).fetchall()
    ioc_types = {r["type"]: int(r["n"]) for r in type_rows}

    return {
        "feeds_total": count("SELECT COUNT(*) FROM feeds"),
        "feeds_24h": count(
            "SELECT COUNT(*) FROM feeds WHERE ingested_at > datetime('now','-1 day')"
        ),
        "iocs_total": count("SELECT COUNT(*) FROM iocs"),
        "iocs_enriched": count("SELECT COUNT(*) FROM iocs WHERE enriched=1"),
        "ioc_types": ioc_types,
        "severity_breakdown": severity_breakdown,
        "sources_active": count("SELECT COUNT(*) FROM sources WHERE active=1"),
        "alerts_unack": count("SELECT COUNT(*) FROM alerts WHERE acknowledged=0"),
        "campaigns_total": count("SELECT COUNT(*) FROM campaigns"),
        "victims_total": count("SELECT COUNT(*) FROM ransomware_victims"),
        "actors_total": count("SELECT COUNT(*) FROM threat_actors"),
    }
