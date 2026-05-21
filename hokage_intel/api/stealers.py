"""
Stealer encyclopedia API endpoints.

Routes:
    GET  /api/stealers              - list families (paginated, searchable)
    GET  /api/stealers/stats        - overall counts
    GET  /api/stealers/{family_id}  - family detail with IOCs
    POST /api/stealers/import/maltrail   - pull historical IOCs from maltrail
    POST /api/stealers/import/threatfox  - pull live IOCs from ThreatFox
                                            (requires Auth-Key in settings)
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from ..stealers import browse, maltrail, threatfox

router = APIRouter()


@router.get("/stealers")
async def list_stealers(
    q: str = Query("", description="Search by name, alias, or id"),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> dict:
    return browse.list_stealers(q=q.strip(), limit=limit, offset=offset)


@router.get("/stealers/stats")
async def stealer_stats() -> dict:
    return browse.stealer_stats()


@router.get("/stealers/threatfox-status")
async def threatfox_status() -> dict:
    """Whether a ThreatFox API key is configured. Used by the UI to decide
    whether the import button is enabled."""
    return {"configured": threatfox.is_configured()}


@router.get("/stealers/{family_id}")
async def get_stealer(family_id: str) -> dict:
    fam = browse.get_stealer(family_id)
    if fam is None:
        raise HTTPException(status_code=404, detail="stealer family not found")
    return fam


@router.post("/stealers/import/maltrail")
async def import_maltrail_iocs() -> dict:
    return await maltrail.import_maltrail()


@router.post("/stealers/import/threatfox")
async def import_threatfox_iocs() -> dict:
    return await threatfox.import_threatfox()


@router.post("/stealers/expand")
async def expand_coverage(limit: int = 100) -> dict:
    """Pull additional infostealer families directly from Malpedia.

    Hits Malpedia's `/api/get/families` (cached 7 days), filters every
    family whose name or description matches infostealer heuristics, and
    inserts up to `limit` of them into the encyclopedia tagged as stealers.

    Quantity is user-controlled — the /stealers UI exposes a selector with
    50 / 100 / 250 / 500 / 1000 / 3500. Idempotent: re-running with a
    higher limit just picks up the rest.

    No API key required.
    """
    from ..stealers.from_malpedia import import_stealers_from_malpedia
    return await import_stealers_from_malpedia(limit=limit)
