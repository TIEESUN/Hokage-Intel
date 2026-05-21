"""Alerts API."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from ..db import get_db, transaction

router = APIRouter()


@router.get("/alerts")
async def list_alerts(
    acknowledged: bool | None = None,
    severity: str | None = None,
    limit: int = Query(100, ge=1, le=500),
) -> dict:
    conn = get_db()
    where = []
    args: list = []
    if acknowledged is not None:
        where.append("acknowledged = ?")
        args.append(1 if acknowledged else 0)
    if severity:
        where.append("severity = ?")
        args.append(severity)

    sql = "SELECT * FROM alerts"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY triggered_at DESC LIMIT ?"
    args.append(limit)

    rows = conn.execute(sql, args).fetchall()
    return {"items": [dict(r) for r in rows]}


@router.post("/alerts/{alert_id}/ack")
async def ack_alert(alert_id: str) -> dict:
    with transaction() as conn:
        cur = conn.execute(
            "UPDATE alerts SET acknowledged = 1 WHERE id = ?", (alert_id,)
        )
    if cur.rowcount == 0:
        raise HTTPException(404, "alert not found")
    return {"ok": True}


@router.post("/alerts/ack-all")
async def ack_all_alerts() -> dict:
    with transaction() as conn:
        cur = conn.execute("UPDATE alerts SET acknowledged = 1 WHERE acknowledged = 0")
    return {"ok": True, "count": cur.rowcount}
