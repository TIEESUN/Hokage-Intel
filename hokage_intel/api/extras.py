"""API endpoints for the 5 extra tools."""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from ..extras import actor_linker, misp, phishing_kit, squatting
from ..utils.iocs import defang, extract, refang

router = APIRouter()


# --- Defang / Refang ----------------------------------------------

class DefangRequest(BaseModel):
    text: str
    direction: str = Field("defang", pattern="^(defang|refang)$")


@router.post("/extras/defang")
async def defang_endpoint(req: DefangRequest) -> dict:
    if req.direction == "refang":
        return {"input": req.text, "output": refang(req.text), "direction": "refang"}
    return {"input": req.text, "output": defang(req.text), "direction": "defang"}


# --- IOC bulk extract --------------------------------------------

class ExtractRequest(BaseModel):
    text: str


@router.post("/extras/extract")
async def extract_endpoint(req: ExtractRequest) -> dict:
    return {"iocs": extract(req.text), "count": len(extract(req.text))}


# --- MISP -------------------------------------------------------

class MispExportRequest(BaseModel):
    ioc_ids: list[str] | None = None
    info: str | None = None


@router.post("/extras/misp/export")
async def misp_export(req: MispExportRequest) -> dict:
    return misp.export_iocs(req.ioc_ids, req.info)


@router.post("/extras/misp/import")
async def misp_import(payload: dict) -> dict:
    try:
        return misp.import_event(payload)
    except Exception as e:
        raise HTTPException(400, f"Invalid MISP payload: {e}")


# --- Phishing kit detector --------------------------------------

class PhishingScanRequest(BaseModel):
    url: str


@router.post("/extras/phishing/scan")
async def phishing_scan(req: PhishingScanRequest) -> dict:
    return await phishing_kit.detect(req.url)


# --- Domain squatting -------------------------------------------

class SquatRequest(BaseModel):
    domain: str
    max_candidates: int = 60


@router.post("/extras/squatting/scan")
async def squat_scan(req: SquatRequest) -> dict:
    return await squatting.scan(req.domain, max_candidates=req.max_candidates)


# --- Actor linker -----------------------------------------------

class ActorLinkRequest(BaseModel):
    type: str
    value: str


@router.post("/extras/actor-linker")
async def actor_link_endpoint(req: ActorLinkRequest) -> dict:
    return actor_linker.link(req.type, req.value)
