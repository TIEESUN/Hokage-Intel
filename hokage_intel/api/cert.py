"""Certificate Intelligence API."""
from __future__ import annotations

import json

from fastapi import APIRouter, Query
from pydantic import BaseModel

from ..cert import certstream
from ..db import get_db, transaction
from ..enrichment.crtsh import CrtShBackend
from ..enrichment.ssl_labs import SSLLabsBackend
from ..utils.timing import now_iso

router = APIRouter()


class DomainQuery(BaseModel):
    domain: str


@router.get("/cert/status")
async def cert_status() -> dict:
    conn = get_db()
    counts = {
        "certificates": int(conn.execute("SELECT COUNT(*) FROM ct_certificates").fetchone()[0]),
    }
    keywords_row = conn.execute(
        "SELECT value FROM settings WHERE key = 'certstream_keywords'"
    ).fetchone()
    return {
        "certstream_running": certstream.is_running(),
        "watch_keywords": (keywords_row["value"].split(",") if keywords_row and keywords_row["value"] else []),
        "counts": counts,
    }


@router.post("/cert/crtsh")
async def cert_crtsh(req: DomainQuery) -> dict:
    """Manual crt.sh lookup with caching via the existing enrichment backend."""
    backend = CrtShBackend()
    res = await backend.enrich("domain", req.domain)
    return res.to_dict()


@router.post("/cert/ssllabs")
async def cert_ssllabs(req: DomainQuery) -> dict:
    backend = SSLLabsBackend()
    res = await backend.enrich("domain", req.domain)
    return res.to_dict()


@router.get("/cert/recent")
async def cert_recent(
    limit: int = Query(100, ge=1, le=500),
    keyword: str | None = None,
) -> dict:
    conn = get_db()
    if keyword:
        rows = conn.execute(
            "SELECT * FROM ct_certificates WHERE cluster_id = ? "
            "ORDER BY issued_at DESC LIMIT ?",
            (f"kw:{keyword.lower()}", limit),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM ct_certificates ORDER BY issued_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        try:
            d["sans"] = json.loads(d.get("sans") or "[]")
        except Exception:
            d["sans"] = []
        out.append(d)
    return {"items": out}


class KeywordsIn(BaseModel):
    keywords: str  # comma-separated


@router.post("/cert/certstream/keywords")
async def cert_set_keywords(payload: KeywordsIn) -> dict:
    """Set the comma-separated keyword watchlist for CertStream filtering."""
    cleaned = ",".join(
        k.strip().lower()
        for k in payload.keywords.split(",")
        if k.strip()
    )
    with transaction() as conn:
        conn.execute(
            """
            INSERT INTO settings (key, value, updated_at)
            VALUES ('certstream_keywords', ?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
            """,
            (cleaned, now_iso()),
        )
    return {"ok": True, "keywords": cleaned.split(",") if cleaned else []}


@router.post("/cert/certstream/start")
async def cert_certstream_start() -> dict:
    return await certstream.start()


@router.post("/cert/certstream/stop")
async def cert_certstream_stop() -> dict:
    return await certstream.stop()
