"""
C2 inventory API.

  GET /api/c2          — paginated, filtered C2 list
  GET /api/c2/stats    — aggregate counts (total, by source, by malware, by country)

The filters are all query-string params. The page UI sends them as the user
types/clicks.
"""
from __future__ import annotations

from fastapi import APIRouter, Query

from ..c2 import list_c2, stats as c2_stats

router = APIRouter()


@router.get("/c2")
async def list_c2_endpoint(
    limit:   int = Query(50, ge=1, le=500),
    offset:  int = Query(0,  ge=0),
    q:       str = Query("", max_length=200, description="Free-text search across host/hostname/malware/hosting"),
    malware: str = Query("", max_length=100, description="Filter by malware family name"),
    country: str = Query("", max_length=10,  description="Filter by ISO country code"),
    source:  str = Query("", max_length=50,  description="Filter by source name (feodo_tracker, threatfox, maltrail, ...)"),
    hosting: str = Query("", max_length=100, description="Filter by hosting company / ASN name"),
) -> dict:
    return await list_c2(
        limit=limit, offset=offset,
        q=q, malware=malware, country=country, source=source, hosting=hosting,
    )


@router.get("/c2/stats")
async def c2_stats_endpoint() -> dict:
    return await c2_stats()


@router.post("/c2/refresh/threatfox")
async def refresh_threatfox(days: int = 7) -> dict:
    """Pull recent ThreatFox C2 IOCs into c2_inventory.

    This uses ThreatFox's `get_iocs` endpoint (firehose) — not the
    per-family `malwareinfo` endpoint the stealer encyclopedia uses.
    Returns thousands of recent C2 entries across every malware family,
    not just the 24 stealer families we seed by default.
    """
    from ..c2_ingest import pull_threatfox_bulk
    return await pull_threatfox_bulk(days=days)


@router.post("/c2/refresh/feodo")
async def refresh_feodo() -> dict:
    """Refresh the Feodo Tracker blocklist + persist it to c2_inventory.

    Feodo's enrichment backend caches the blocklist in process memory
    once it's first pulled — but that cache vanishes on restart and the
    /c2 page won't show Feodo entries until someone runs an IP enrichment.
    This endpoint persists everything to disk so it shows up immediately.
    """
    from ..c2_ingest import pull_feodo_bulk
    return await pull_feodo_bulk()
