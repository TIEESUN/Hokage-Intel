"""Threat Actor Encyclopedia API."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from ..actors import browse
from ..actors.malpedia import import_malpedia
from ..actors.maltrail import import_maltrail_for_actors
from ..actors.mitre import import_mitre
from ..actors.otx import import_otx_iocs

router = APIRouter()


@router.get("/actors")
async def list_actors(
    q: str | None = None,
    motivation: str | None = None,
    country: str | None = None,
    limit: int = Query(200, ge=1, le=1000),
    offset: int = Query(0, ge=0),
) -> dict:
    return browse.list_actors(
        q=q, motivation=motivation, country=country,
        limit=limit, offset=offset,
    )


@router.get("/actors/stats")
async def actors_stats() -> dict:
    return browse.stats()


@router.get("/actors/{actor_id}")
async def get_actor(actor_id: str) -> dict:
    actor = browse.get_actor(actor_id)
    if not actor:
        raise HTTPException(404, "actor not found")
    return actor


# --- Importers --------------------------------------------------------------

@router.post("/actors/import/mitre")
async def import_mitre_endpoint(force: bool = False) -> dict:
    """Pull (or refresh) MITRE ATT&CK groups."""
    return await import_mitre(force=force)


@router.post("/actors/import/malpedia")
async def import_malpedia_endpoint(force: bool = False) -> dict:
    """Pull Malpedia actors, malware families, and references.

    Enriches existing MITRE actors when names match Malpedia synonyms; inserts
    Malpedia-only actors otherwise. Also populates `malware_families` and
    builds the actor↔family attribution map. Run AFTER MITRE for best results.
    """
    return await import_malpedia(force=force)


@router.post("/actors/import/otx-iocs")
async def import_otx_endpoint(max_actors: int = 10) -> dict:
    """Pull OTX pulse IOCs and attribute them to known actors.

    Requires AlienVault OTX API key. Capped at top-N actors (alphabetical) to
    avoid burning OTX free-tier quota in one shot.

    Note: this is the blocking version — for the live progress UI prefer
    `/actors/import/otx-iocs/stream` (SSE) which doesn't hit browser fetch
    timeouts on long imports.
    """
    return await import_otx_iocs(max_actors=max_actors)


@router.get("/actors/import/otx-iocs/stream")
async def import_otx_stream(max_actors: int = 10):
    """Server-Sent Events stream of per-actor progress for OTX IOC import.

    The non-streaming version often hits browser fetch timeouts (~60s) when
    importing more than a handful of actors because OTX rate-limits hard
    and we make 2+ requests per actor per alias. This endpoint pushes a
    progress event per completed actor so the UI shows live progress and
    the connection stays alive through the full multi-minute import.

    Event schema (data: JSON):
      kind=start      total_actors, note
      kind=actor      index, total, actor_name, pulses, iocs, running_total_iocs
                      (or 'error' field if that actor failed)
      kind=error      error string (fatal — no key, no actors)
      kind=done       actors_processed, total_iocs, total_pulses, errors[]
    """
    import json as _json
    from sse_starlette.sse import EventSourceResponse
    from ..actors.otx import stream_otx_iocs

    async def event_stream():
        async for evt in stream_otx_iocs(max_actors=max_actors):
            yield {"event": "message", "data": _json.dumps(evt)}

    return EventSourceResponse(event_stream())


@router.post("/actors/import/maltrail")
async def import_maltrail_endpoint(force_refresh: bool = False) -> dict:
    """Pull APT-attributed IOCs from maltrail's `trails/static/malware/apt_*.txt`.

    Walks every `apt_*.txt` file in maltrail's GitHub repo, matches each
    file to an actor in our DB by name/alias (case-insensitive), and
    persists the indicators to `actor_iocs` with `source='maltrail'`.

    Files we can't match to an existing actor get a skeleton actor profile
    auto-created (so the IOCs always have a home). Run MITRE/Malpedia
    afterwards to enrich the skeletons with vendor data.

    force_refresh=true ignores the 7-day on-disk cache and re-pulls every
    file. Use when a domain you expect to find isn't showing up — the
    cache may be stale relative to maltrail's HEAD on GitHub.

    For per-file progress (the import processes ~75 files), use the SSE
    streaming endpoint at /actors/import/maltrail/stream instead.
    """
    return await import_maltrail_for_actors(force_refresh=force_refresh)


@router.get("/actors/import/maltrail/stream")
async def stream_maltrail_endpoint(force_refresh: bool = False):
    """SSE stream of per-file progress for the Maltrail importer.

    Each event has `kind` ∈ {start, file, done, error}. The `file` events
    carry filename + status (matched/auto_created/unmatched/failed) +
    indicator counts so the UI can show real-time progress without
    hitting the browser fetch timeout that the blocking endpoint risks
    on slow GitHub connections.
    """
    import json as _json
    from sse_starlette.sse import EventSourceResponse
    from ..actors.maltrail import stream_maltrail_for_actors

    async def event_stream():
        async for evt in stream_maltrail_for_actors(force_refresh=force_refresh):
            yield {"event": "message", "data": _json.dumps(evt)}

    return EventSourceResponse(event_stream())


# --- Malware families -------------------------------------------------------

@router.get("/families")
async def list_families(
    q: str | None = None,
    platform: str | None = None,
    limit: int = Query(200, ge=1, le=1000),
    offset: int = Query(0, ge=0),
) -> dict:
    return browse.list_families(q=q, platform=platform, limit=limit, offset=offset)


@router.get("/families/{family_id}")
async def get_family(family_id: str) -> dict:
    fam = browse.get_family(family_id)
    if not fam:
        raise HTTPException(404, "family not found")
    return fam
