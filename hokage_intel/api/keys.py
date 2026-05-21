"""API keys management. Stored locally in SQLite, never leaves the host."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from ..config import TOOL_HAS_AUTH_TIER, TOOL_REQUIRES_KEY
from ..enrichment import registry
from ..utils.keys import delete_key, get_key, list_keys, set_key

router = APIRouter()


class KeyIn(BaseModel):
    tool: str
    value: str = Field(..., min_length=1)


@router.get("/keys")
async def get_keys() -> dict:
    """List all configured keys (masked) + the catalog of tools."""
    catalog = []
    for name, b in registry.items():
        catalog.append({
            "name": name,
            "label": b.label,
            "requires_key": TOOL_REQUIRES_KEY.get(name, False),
            "has_auth_tier": TOOL_HAS_AUTH_TIER.get(name, False),
            "homepage": b.homepage,
            "signup_url": b.signup_url,
            "supported_types": list(b.supported_types),
            "configured": bool(get_key(name)),
        })

    # Sort: requires_key first, then has_auth_tier, then keyless-no-auth
    catalog.sort(
        key=lambda x: (
            0 if x["requires_key"] else (1 if x["has_auth_tier"] else 2),
            x["label"].lower(),
        )
    )

    return {
        "keys": list_keys(),
        "catalog": catalog,
    }


@router.post("/keys")
async def add_key(payload: KeyIn) -> dict:
    if payload.tool not in registry:
        # Allow setting keys for non-enrichment tools too (Telegram, AI providers, GitHub, HIBP, PhishStats, abuse.ch shared)
        allowed = {
            "telegram_api_id", "telegram_api_hash", "telegram_session",
            "groq", "gemini", "openai", "anthropic", "openrouter",
            "github_search", "hibp", "phishstats",
            "abusech",  # shared key for URLhaus / ThreatFox / MalwareBazaar / YARAify
        }
        if payload.tool not in allowed:
            raise HTTPException(
                400,
                f"Unknown tool '{payload.tool}'. "
                "It must be a registered enrichment backend or one of the allowed misc keys.",
            )
    set_key(payload.tool, payload.value)
    return {"ok": True}


@router.delete("/keys/{tool}")
async def delete_key_endpoint(tool: str) -> dict:
    delete_key(tool)
    return {"ok": True}
