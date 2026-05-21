"""Sources management."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from ..db import get_db, transaction
from ..utils.timing import now_iso, short_id

router = APIRouter()


class SourceIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    type: str = Field(..., pattern="^(rss|telegram|article|manual|json|html)$")
    identifier: str = Field(..., min_length=1, max_length=2000)
    category: str | None = "general"
    active: bool = True


class SourceUpdate(BaseModel):
    name: str | None = None
    identifier: str | None = None
    category: str | None = None
    active: bool | None = None
    retired: bool | None = None


@router.get("/sources")
async def list_sources() -> dict:
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM sources ORDER BY retired ASC, active DESC, name ASC"
    ).fetchall()
    return {"items": [dict(r) for r in rows]}


@router.post("/sources")
async def add_source(payload: SourceIn) -> dict:
    sid = "src_" + short_id()[:12]
    with transaction() as conn:
        conn.execute(
            """
            INSERT INTO sources
              (id, name, type, identifier, category, active,
               scrape_count, consecutive_failures, retired, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 0, 0, 0, ?)
            """,
            (sid, payload.name, payload.type, payload.identifier,
             payload.category, 1 if payload.active else 0, now_iso()),
        )
    return {"ok": True, "id": sid}


@router.patch("/sources/{source_id}")
async def update_source(source_id: str, payload: SourceUpdate) -> dict:
    fields = []
    args: list = []
    for k, v in payload.model_dump(exclude_unset=True).items():
        if k in ("active", "retired"):
            fields.append(f"{k} = ?")
            args.append(1 if v else 0)
        else:
            fields.append(f"{k} = ?")
            args.append(v)
    if not fields:
        return {"ok": True, "updated": 0}

    # If un-retiring, also clear the failure counter so it gets a fresh chance
    if payload.retired is False:
        fields.append("consecutive_failures = 0")
        fields.append("last_error = NULL")

    args.append(source_id)
    with transaction() as conn:
        cur = conn.execute(
            f"UPDATE sources SET {', '.join(fields)} WHERE id = ?", args
        )
    if cur.rowcount == 0:
        raise HTTPException(404, "source not found")
    return {"ok": True, "updated": cur.rowcount}


@router.delete("/sources/{source_id}")
async def delete_source(source_id: str) -> dict:
    with transaction() as conn:
        cur = conn.execute("DELETE FROM sources WHERE id = ?", (source_id,))
    if cur.rowcount == 0:
        raise HTTPException(404, "source not found")
    return {"ok": True}


@router.post("/sources/{source_id}/test")
async def test_source(source_id: str) -> dict:
    """Force a single fetch and return the result without affecting auto-retire."""
    conn = get_db()
    row = conn.execute(
        "SELECT id, name, type, identifier, category FROM sources WHERE id = ?",
        (source_id,),
    ).fetchone()
    if not row:
        raise HTTPException(404, "source not found")

    src = dict(row)
    if src["type"] == "rss":
        from ..ingestion.rss import _ingest_one
        stats = await _ingest_one(src)
    elif src["type"] == "html":
        from ..ingestion.html_scraper import _ingest_one as _html_ingest_one, _load_recipes
        stats = await _html_ingest_one(src, _load_recipes())
    elif src["type"] == "json":
        from ..ingestion.json_feeds import _ingest_kev
        stats = await _ingest_kev(src)
    elif src["type"] == "telegram":
        from ..ingestion.telegram_web import ingest_one_telegram_source
        stats = await ingest_one_telegram_source(src)
    else:
        return {
            "ok": False,
            "message": f"Test only supports rss/html/json/telegram sources right now (this is type='{src['type']}').",
        }

    return {
        "ok": stats.get("error") is None,
        "stats": stats,
    }


class TelegramValidateIn(BaseModel):
    channel: str = Field(..., min_length=1, max_length=200)


@router.post("/sources/telegram/validate")
async def telegram_validate(payload: TelegramValidateIn) -> dict:
    """Pre-flight a Telegram channel before adding it as a source. Returns
    the normalized handle, channel title, and sample message count so the
    UI can confirm with the user before saving.
    """
    from ..ingestion.telegram_web import validate_channel
    return await validate_channel(payload.channel)


class TelegramAddIn(BaseModel):
    channel: str = Field(..., min_length=1, max_length=200)
    category: str | None = "general"


@router.post("/sources/telegram/add")
async def telegram_add(payload: TelegramAddIn) -> dict:
    """Validate + add a Telegram channel as a source. Atomic: only saves
    if the validate step succeeds.
    """
    from ..ingestion.telegram_web import validate_channel, normalize_channel

    norm = normalize_channel(payload.channel)
    if not norm:
        return {"ok": False, "error": "Invalid channel username/URL"}

    # Don't add the same channel twice
    conn = get_db()
    existing = conn.execute(
        "SELECT id, name FROM sources WHERE type = 'telegram' AND identifier = ?",
        (norm,),
    ).fetchone()
    if existing:
        return {"ok": False, "error": f"Already added as '{existing['name']}'", "existing_id": existing["id"]}

    info = await validate_channel(norm)
    if not info.get("ok"):
        return {"ok": False, "error": info.get("error", "Validation failed")}

    # Insert
    sid = "src_tg_" + short_id()[:10]
    display_name = info.get("title") or f"Telegram: @{norm}"
    with transaction() as conn:
        conn.execute(
            """
            INSERT INTO sources
              (id, name, type, identifier, category, active,
               scrape_count, consecutive_failures, retired, created_at)
            VALUES (?, ?, 'telegram', ?, ?, 1, 0, 0, 0, ?)
            """,
            (sid, display_name, norm, payload.category or "general", now_iso()),
        )
    return {
        "ok": True,
        "id": sid,
        "channel": norm,
        "name": display_name,
        "sample_message_count": info.get("sample_message_count", 0),
    }
