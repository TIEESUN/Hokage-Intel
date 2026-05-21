"""Campaign management API."""
from __future__ import annotations

import json

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from ..db import get_db, transaction
from ..utils.timing import now_iso, short_id

router = APIRouter()


class CampaignIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    description: str | None = None
    status: str = "growing"
    tags: list[str] = []
    ioc_ids: list[str] = []
    attribution: str | None = None
    notes: str | None = None


class CampaignUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    status: str | None = None
    tags: list[str] | None = None
    attribution: str | None = None
    notes: str | None = None


class IocAddIn(BaseModel):
    ioc_ids: list[str]


def _row_to_campaign(row, conn=None) -> dict:
    d = dict(row)
    for f in ("ioc_ids", "tags"):
        v = d.get(f)
        if isinstance(v, str) and v.strip():
            try:
                d[f] = json.loads(v)
            except Exception:
                d[f] = []
        else:
            d[f] = []
    return d


@router.get("/campaigns")
async def list_campaigns() -> dict:
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM campaigns ORDER BY last_activity DESC, created_at DESC"
    ).fetchall()
    return {"items": [_row_to_campaign(r) for r in rows]}


@router.post("/campaigns")
async def create_campaign(payload: CampaignIn) -> dict:
    cid = "camp_" + short_id()[:12]
    ts = now_iso()
    with transaction() as conn:
        conn.execute(
            """
            INSERT INTO campaigns
              (id, name, description, status, created_at, last_activity,
               analyst_notes, ioc_ids, tags, attribution)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                cid, payload.name, payload.description, payload.status,
                ts, ts, payload.notes,
                json.dumps(payload.ioc_ids), json.dumps(payload.tags),
                payload.attribution,
            ),
        )
    return {"ok": True, "id": cid}


@router.get("/campaigns/{campaign_id}")
async def get_campaign(campaign_id: str) -> dict:
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM campaigns WHERE id = ?", (campaign_id,)
    ).fetchone()
    if not row:
        raise HTTPException(404, "campaign not found")
    camp = _row_to_campaign(row)

    # Resolve IOC details for the IDs in ioc_ids
    iocs = []
    if camp["ioc_ids"]:
        placeholders = ",".join("?" * len(camp["ioc_ids"]))
        ioc_rows = conn.execute(
            f"SELECT * FROM iocs WHERE id IN ({placeholders})",
            camp["ioc_ids"],
        ).fetchall()
        for r in ioc_rows:
            d = dict(r)
            iocs.append({
                "id": d["id"], "type": d["type"], "value": d["value"],
                "severity": d["severity"], "first_seen": d["first_seen"],
                "last_seen": d["last_seen"], "enriched": bool(d["enriched"]),
                "confidence": d["confidence"],
            })
    camp["iocs"] = iocs
    return camp


@router.patch("/campaigns/{campaign_id}")
async def update_campaign(campaign_id: str, payload: CampaignUpdate) -> dict:
    fields = []
    args: list = []
    for k, v in payload.model_dump(exclude_unset=True).items():
        if k == "tags":
            fields.append("tags = ?")
            args.append(json.dumps(v or []))
        elif k == "notes":
            fields.append("analyst_notes = ?")
            args.append(v)
        else:
            fields.append(f"{k} = ?")
            args.append(v)
    fields.append("last_activity = ?")
    args.append(now_iso())
    args.append(campaign_id)

    with transaction() as conn:
        cur = conn.execute(
            f"UPDATE campaigns SET {', '.join(fields)} WHERE id = ?", args
        )
    if cur.rowcount == 0:
        raise HTTPException(404, "campaign not found")
    return {"ok": True, "updated": cur.rowcount}


@router.post("/campaigns/{campaign_id}/iocs/add")
async def add_iocs(campaign_id: str, payload: IocAddIn) -> dict:
    conn = get_db()
    row = conn.execute(
        "SELECT ioc_ids FROM campaigns WHERE id = ?", (campaign_id,)
    ).fetchone()
    if not row:
        raise HTTPException(404, "campaign not found")
    try:
        existing = json.loads(row["ioc_ids"]) if row["ioc_ids"] else []
    except Exception:
        existing = []
    existing_set = set(existing)
    added = 0
    for iid in payload.ioc_ids:
        if iid not in existing_set:
            existing.append(iid)
            existing_set.add(iid)
            added += 1
    with transaction() as conn:
        conn.execute(
            "UPDATE campaigns SET ioc_ids = ?, last_activity = ? WHERE id = ?",
            (json.dumps(existing), now_iso(), campaign_id),
        )
    return {"ok": True, "added": added, "total": len(existing)}


@router.post("/campaigns/{campaign_id}/iocs/remove")
async def remove_iocs(campaign_id: str, payload: IocAddIn) -> dict:
    conn = get_db()
    row = conn.execute(
        "SELECT ioc_ids FROM campaigns WHERE id = ?", (campaign_id,)
    ).fetchone()
    if not row:
        raise HTTPException(404, "campaign not found")
    try:
        existing = json.loads(row["ioc_ids"]) if row["ioc_ids"] else []
    except Exception:
        existing = []
    to_remove = set(payload.ioc_ids)
    new_list = [i for i in existing if i not in to_remove]
    removed = len(existing) - len(new_list)
    with transaction() as conn:
        conn.execute(
            "UPDATE campaigns SET ioc_ids = ?, last_activity = ? WHERE id = ?",
            (json.dumps(new_list), now_iso(), campaign_id),
        )
    return {"ok": True, "removed": removed, "total": len(new_list)}


@router.delete("/campaigns/{campaign_id}")
async def delete_campaign(campaign_id: str) -> dict:
    with transaction() as conn:
        cur = conn.execute("DELETE FROM campaigns WHERE id = ?", (campaign_id,))
    if cur.rowcount == 0:
        raise HTTPException(404, "campaign not found")
    return {"ok": True}


# =========================================================================
# AI Campaign Generator
# =========================================================================

class GenerateIn(BaseModel):
    mode:  str = Field(..., description="'actor' or 'country'")
    query: str = Field(..., min_length=1, max_length=200)


@router.post("/campaigns/generate")
async def generate_endpoint(payload: GenerateIn) -> dict:
    """Generate draft campaign proposals via LLM + local data mapping.

    Returns a list of CampaignProposal dicts. Nothing is written to the
    campaigns table — call `/campaigns/generate/accept` to commit one.
    """
    from ..campaigns_generator import generate_proposals
    return await generate_proposals(payload.mode, payload.query)


class AcceptIn(BaseModel):
    proposal: dict


@router.post("/campaigns/generate/accept")
async def accept_endpoint(payload: AcceptIn) -> dict:
    """Commit one proposal as a real campaign row. The proposal dict can be
    edited client-side before submission — we just trust what comes in.
    """
    from ..campaigns_generator import accept_proposal
    if not payload.proposal or not payload.proposal.get("name"):
        raise HTTPException(400, "Proposal must have a name")
    out = accept_proposal(payload.proposal)
    return {"ok": True, **out}


@router.get("/campaigns/generate/autocomplete")
async def autocomplete_endpoint(mode: str, q: str = "") -> dict:
    """Autocomplete options for the generator input.
    mode = 'actor' returns actors from our DB; mode = 'country' returns canonical countries.
    """
    from ..campaigns_generator import autocomplete
    if mode not in ("actor", "country"):
        raise HTTPException(400, "mode must be 'actor' or 'country'")
    return {"items": autocomplete(mode, q)}
