"""
Enrichment API.

  POST /api/enrich       — run all backends for given (type, value)
  GET  /api/enrich/tools — list available backends and their key state
  POST /api/enrich/single — run one specific backend
"""
from __future__ import annotations

import asyncio
import json

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from ..db import get_db, transaction
from ..enrichment import get_backends_for, list_backends, registry
from ..utils.iocs import detect_type
from ..utils.timing import now_iso, sha256_id

router = APIRouter()


class EnrichRequest(BaseModel):
    value: str = Field(..., min_length=1)
    type: str | None = None      # auto-detect if not given
    tools: list[str] | None = None   # if None, run all eligible tools


@router.get("/enrich/tools")
async def list_tools() -> dict:
    """Return all enrichment backends + their key + auth-tier state."""
    from ..utils.keys import get_key

    backends = list_backends()
    for b in backends:
        b["has_key"] = bool(get_key(b["name"]))
    return {"items": backends}


@router.get("/enrich/pivots/{ioc_type}")
async def pivot_suggestions(ioc_type: str) -> dict:
    """Static pivot guidance for a given IOC type — kept for backwards-compat.
    The dynamic version (POST below) is what the UI uses now."""
    from ..utils.pivot_matrix import pivots_for
    from ..utils.keys import get_key

    pivots = pivots_for(ioc_type)
    enriched = []
    for p in pivots:
        configured = [t for t in p.get("tools", []) if get_key(t)]
        enriched.append({**p, "tools_configured": configured})
    return {"ioc_type": ioc_type.lower(), "pivots": enriched}


class DynamicPivotIn(BaseModel):
    type: str = Field(..., min_length=1, max_length=30)
    value: str = Field(..., min_length=1, max_length=2048)
    results: list[dict] = Field(default_factory=list)


@router.post("/enrich/pivots")
async def dynamic_pivots(payload: DynamicPivotIn) -> dict:
    """Generate personalized pivots based on the enrichment results we just
    got back. Different IOCs of the same type produce different pivot lists
    based on what each backend returned and what's already in our local DB.

    Designed to be called by the /enrich UI immediately after enrichment
    finishes — the client passes back the results array it just received.
    """
    from ..utils.dynamic_pivots import generate_pivots
    pivots = generate_pivots(payload.type, payload.value, payload.results)
    return {"type": payload.type, "value": payload.value, "pivots": pivots}


@router.post("/enrich/pivots-tab")
async def pivots_tab(payload: DynamicPivotIn) -> dict:
    """Extract fingerprints + related artifacts from enrichment results.

    Distinct from /enrich/pivots (which suggests *what to investigate next*).
    This endpoint surfaces *what we already found* — cert SHA256s, SANs,
    related domains, companion hashes, ASN — formatted for a Censys-style
    Pivots table on the IOC detail.
    """
    from ..utils.pivots_tab import generate_pivots_tab
    out = generate_pivots_tab(payload.type, payload.value, payload.results)
    return {"type": payload.type, "value": payload.value, **out}


@router.post("/enrich")
async def enrich(req: EnrichRequest) -> dict:
    ioc_type = req.type or detect_type(req.value)
    if not ioc_type:
        raise HTTPException(400, f"Could not detect IOC type for '{req.value}'.")

    eligible = get_backends_for(ioc_type)
    if req.tools:
        eligible = [b for b in eligible if b.name in req.tools]

    # Track backends that were SKIPPED because they don't support this IOC type —
    # so the UI can show "5 backends skipped: crt.sh, ssl_labs, ..." instead of
    # silently running fewer tools than the user expects.
    eligible_names = {b.name for b in eligible}
    ineligible = []
    for name, b in registry.items():
        if name not in eligible_names:
            ineligible.append({
                "name": name,
                "label": b.label,
                "supported_types": list(b.supported_types),
            })

    if not eligible:
        return {
            "type": ioc_type, "value": req.value, "results": [],
            "ineligible": ineligible,
            "message": "No enrichment backends support this IOC type.",
        }

    coros = [b.enrich(ioc_type, req.value) for b in eligible]
    raw_results = await asyncio.gather(*coros, return_exceptions=True)

    results = []
    for r in raw_results:
        if isinstance(r, Exception):
            results.append({
                "tool": "?", "status": "error", "message": str(r), "layer": "api",
            })
        else:
            results.append(r.to_dict())

    # Persist as enrichment summary on the IOC, if it exists.
    _persist_enrichment(ioc_type, req.value, results)

    return {
        "type": ioc_type, "value": req.value,
        "results": results, "ineligible": ineligible,
    }


class SingleRequest(BaseModel):
    tool: str
    value: str
    type: str | None = None


@router.post("/enrich/single")
async def enrich_single(req: SingleRequest) -> dict:
    if req.tool not in registry:
        raise HTTPException(404, f"Unknown tool '{req.tool}'.")

    ioc_type = req.type or detect_type(req.value)
    if not ioc_type:
        raise HTTPException(400, f"Could not detect IOC type for '{req.value}'.")

    backend = registry[req.tool]
    if not backend.supports(ioc_type):
        raise HTTPException(
            400,
            f"Tool '{req.tool}' does not support IOC type '{ioc_type}'.",
        )

    result = await backend.enrich(ioc_type, req.value)
    return result.to_dict()


def _persist_enrichment(ioc_type: str, value: str, results: list[dict]) -> None:
    conn = get_db()
    ioc_id = sha256_id("ioc", ioc_type, value)[:32]
    row = conn.execute("SELECT 1 FROM iocs WHERE id = ?", (ioc_id,)).fetchone()
    if not row:
        return  # IOC isn't tracked yet; not an error

    summary = {
        "results": results,
        "updated_at": now_iso(),
    }
    with transaction() as conn:
        conn.execute(
            "UPDATE iocs SET enriched = 1, enrichment_data = ? WHERE id = ?",
            (json.dumps(summary, default=str), ioc_id),
        )
