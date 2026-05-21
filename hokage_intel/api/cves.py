"""
CVE Encyclopedia API.

  GET  /api/cves                       — paginated list with filters
  GET  /api/cves/stats                  — total/enriched/kev/severity counts
  GET  /api/cves/{cve_id}              — full detail including linked actors
  POST /api/cves/seed-from-feeds       — scan feeds, seed cves table + actor links
  POST /api/cves/import/cisa-kev       — pull CISA Known-Exploited list
  POST /api/cves/enrich-pending        — pull from NVD 2.0 to fill missing details
  POST /api/cves/enrich/{cve_id}       — enrich one CVE on demand
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

router = APIRouter()


@router.get("/cves")
async def list_cves_endpoint(
    limit:    int  = Query(50, ge=1, le=500),
    offset:   int  = Query(0,  ge=0),
    q:        str  = Query("", max_length=200),
    severity: str  = Query("", max_length=20),
    kev_only: bool = Query(False),
    ransomware_only: bool = Query(False),
    vendor:   str  = Query("", max_length=80),
    actor_id: str  = Query("", max_length=80),
) -> dict:
    from ..cves import list_cves
    return list_cves(
        limit=limit, offset=offset, q=q, severity=severity,
        kev_only=kev_only, ransomware_only=ransomware_only,
        vendor=vendor, actor_id=actor_id,
    )


@router.get("/cves/stats")
async def cves_stats_endpoint() -> dict:
    from ..cves import stats as cve_stats
    return cve_stats()


@router.get("/cves/{cve_id}")
async def cve_detail_endpoint(cve_id: str) -> dict:
    from ..cves import cve_detail
    d = cve_detail(cve_id)
    if d is None:
        raise HTTPException(404, "CVE not found")
    return d


@router.post("/cves/seed-from-feeds")
async def seed_from_feeds_endpoint(limit: int = 5000) -> dict:
    """Scan the last N feed items for CVE-IDs and seed them into the
    cves table (creates rows but doesn't enrich). Also creates cve_actors
    links when a feed item mentions both an actor and a CVE.
    """
    from ..cves import seed_cves_from_feeds
    return seed_cves_from_feeds(limit=limit)


@router.post("/cves/import/cisa-kev")
async def import_cisa_kev_endpoint() -> dict:
    """Pull CISA Known-Exploited Vulnerabilities list — fastest way to
    populate the encyclopedia with the CVEs you actually care about
    (anything CISA mandates federal agencies patch is high-priority)."""
    from ..cves import import_cisa_kev
    return await import_cisa_kev()


@router.post("/cves/enrich-pending")
async def enrich_pending_endpoint(max_cves: int = 500) -> dict:
    """Pull NVD 2.0 data for every CVE currently in the table that
    hasn't been enriched yet. NVD rate-limits aggressively without an
    API key — set api_keys.nvd on /settings to speed up by ~10×.
    """
    from ..cves import enrich_all_pending
    return await enrich_all_pending(max_cves=max_cves)


@router.post("/cves/enrich/{cve_id}")
async def enrich_one_endpoint(cve_id: str) -> dict:
    """Enrich a single CVE on demand (e.g. from the detail page)."""
    from ..cves import _fetch_nvd_cve, _upsert_cve
    parsed = await _fetch_nvd_cve(cve_id.upper())
    if parsed is None:
        raise HTTPException(404, "NVD has no record for that CVE-ID, or it's unreachable.")
    _upsert_cve(parsed)
    return {"ok": True, "cve_id": parsed["cve_id"]}
