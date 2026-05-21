"""Generic settings key/value store."""
from __future__ import annotations

from fastapi import APIRouter, Query
from pydantic import BaseModel

from ..db import get_db, transaction
from ..utils.timing import now_iso

router = APIRouter()


class SettingIn(BaseModel):
    key: str
    value: str


@router.get("/settings")
async def get_settings() -> dict:
    conn = get_db()
    rows = conn.execute("SELECT key, value, updated_at FROM settings").fetchall()
    return {"items": [dict(r) for r in rows]}


@router.get("/settings/get")
async def get_one(key: str = Query(...)) -> dict:
    """Read a single setting value by key."""
    conn = get_db()
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return {"key": key, "value": row["value"] if row else None}


@router.post("/settings/set")
async def set_one(payload: SettingIn) -> dict:
    """Convenience write endpoint matching the GET-style read above."""
    with transaction() as conn:
        conn.execute(
            """
            INSERT INTO settings (key, value, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET
              value = excluded.value,
              updated_at = excluded.updated_at
            """,
            (payload.key, payload.value, now_iso()),
        )
    return {"ok": True, "key": payload.key, "value": payload.value}


@router.post("/settings")
async def set_setting(payload: SettingIn) -> dict:
    with transaction() as conn:
        conn.execute(
            """
            INSERT INTO settings (key, value, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET
              value = excluded.value,
              updated_at = excluded.updated_at
            """,
            (payload.key, payload.value, now_iso()),
        )
    return {"ok": True}


@router.delete("/settings/{key}")
async def delete_setting(key: str) -> dict:
    with transaction() as conn:
        conn.execute("DELETE FROM settings WHERE key = ?", (key,))
    return {"ok": True}
