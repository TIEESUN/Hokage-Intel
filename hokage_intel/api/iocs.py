"""IOC library API."""
from __future__ import annotations

import json

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from ..db import get_db, transaction
from ..utils.iocs import detect_type
from ..utils.timing import now_iso, sha256_id

router = APIRouter()


class IOCIn(BaseModel):
    type: str | None = None       # auto-detect if omitted
    value: str = Field(..., min_length=1)
    severity: str = "info"
    tags: list[str] = []
    notes: str | None = None
    confidence: int = Field(50, ge=0, le=100)
    tlp: str = "WHITE"


@router.get("/iocs")
async def list_iocs(
    type: str | None = None,
    severity: str | None = None,
    enriched: bool | None = None,
    q: str | None = None,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
) -> dict:
    conn = get_db()
    where = []
    args: list = []
    if type and type != "all":
        where.append("type = ?")
        args.append(type)
    if severity and severity != "all":
        where.append("severity = ?")
        args.append(severity)
    if enriched is not None:
        where.append("enriched = ?")
        args.append(1 if enriched else 0)
    if q:
        where.append("value LIKE ?")
        args.append(f"%{q}%")

    sql = "SELECT * FROM iocs"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY last_seen DESC LIMIT ? OFFSET ?"
    args.extend([limit, offset])

    rows = conn.execute(sql, args).fetchall()

    count_sql = "SELECT COUNT(*) FROM iocs"
    if where:
        count_sql += " WHERE " + " AND ".join(where)
    total = int(conn.execute(count_sql, args[:-2]).fetchone()[0])

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [_row_to_ioc(r) for r in rows],
    }


@router.get("/iocs/{ioc_id}")
async def get_ioc(ioc_id: str) -> dict:
    conn = get_db()
    row = conn.execute("SELECT * FROM iocs WHERE id = ?", (ioc_id,)).fetchone()
    if not row:
        raise HTTPException(404, "ioc not found")
    return _row_to_ioc(row)


@router.post("/iocs")
async def add_ioc(payload: IOCIn) -> dict:
    ioc_type = payload.type or detect_type(payload.value)
    if not ioc_type:
        raise HTTPException(
            400, f"Could not detect IOC type for value '{payload.value}'."
        )
    ts = now_iso()
    ioc_id = sha256_id("ioc", ioc_type, payload.value)[:32]
    with transaction() as conn:
        conn.execute(
            """
            INSERT INTO iocs
              (id, type, value, severity, tags, analyst_notes,
               confidence, tlp, first_seen, last_seen, enriched)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
            ON CONFLICT(type, value) DO UPDATE SET
              severity = excluded.severity,
              tags = excluded.tags,
              analyst_notes = excluded.analyst_notes,
              confidence = excluded.confidence,
              tlp = excluded.tlp,
              last_seen = excluded.last_seen
            """,
            (
                ioc_id, ioc_type, payload.value, payload.severity,
                json.dumps(payload.tags), payload.notes,
                payload.confidence, payload.tlp, ts, ts,
            ),
        )
    return {"ok": True, "id": ioc_id, "type": ioc_type}


@router.delete("/iocs/{ioc_id}")
async def delete_ioc(ioc_id: str) -> dict:
    with transaction() as conn:
        cur = conn.execute("DELETE FROM iocs WHERE id = ?", (ioc_id,))
    if cur.rowcount == 0:
        raise HTTPException(404, "ioc not found")
    return {"ok": True}


def _row_to_ioc(row) -> dict:
    d = dict(row)
    for f in ("tags", "campaign_ids", "actor_links"):
        v = d.get(f)
        if isinstance(v, str) and v.strip():
            try:
                d[f] = json.loads(v)
            except Exception:
                d[f] = []
        else:
            d[f] = []
    enrichment_data = d.get("enrichment_data")
    if isinstance(enrichment_data, str) and enrichment_data.strip():
        try:
            d["enrichment_data"] = json.loads(enrichment_data)
        except Exception:
            d["enrichment_data"] = None
    return d
