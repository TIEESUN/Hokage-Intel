"""
AI configuration API.

Endpoints:
  GET  /api/ai/config              — current AI configuration (provider, model, has_key)
  GET  /api/ai/providers           — full provider catalogue (for the settings dropdown)
  POST /api/ai/config              — save a new configuration
  POST /api/ai/test                — test the current (or supplied) config with a 1-token ping
  DELETE /api/ai/config            — wipe the AI configuration
"""
from __future__ import annotations

import logging
from typing import Optional

from fastapi import APIRouter
from pydantic import BaseModel, Field

from ..ai.providers import (
    SUPPORTED_PROVIDERS,
    pick_provider,
    provider_catalog,
    test_connection,
)
from ..utils.keys import get_key, set_key, delete_key

log = logging.getLogger(__name__)

router = APIRouter()


@router.get("/ai/providers")
async def list_providers() -> dict:
    """Return the supported provider catalogue for the settings UI."""
    return {"providers": provider_catalog()}


@router.get("/ai/config")
async def get_config() -> dict:
    """Current AI configuration — what's stored, what's resolved, status."""
    provider_raw = get_key("ai_provider") or ""
    cfg = pick_provider()
    return {
        "provider":   provider_raw,
        "model":      get_key("ai_model") or "",
        "base_url":   get_key("ai_base_url") or "",
        "has_key":    bool(get_key("ai_key")),
        "configured": cfg is not None,
        "resolved":   {
            "provider": cfg.name,
            "model":    cfg.model,
            "label":    cfg.label,
            "supports_web_search": cfg.supports_web_search,
        } if cfg else None,
    }


class AIConfigIn(BaseModel):
    provider: str = Field(..., min_length=1, max_length=30)
    key:      Optional[str] = Field("", max_length=500)
    model:    Optional[str] = Field("", max_length=200)
    base_url: Optional[str] = Field("", max_length=500)


@router.post("/ai/config")
async def save_config(payload: AIConfigIn) -> dict:
    """Persist AI configuration. Empty fields clear that key."""
    if payload.provider not in SUPPORTED_PROVIDERS:
        return {
            "ok": False,
            "error": f"Unsupported provider '{payload.provider}'. Supported: {', '.join(SUPPORTED_PROVIDERS.keys())}",
        }
    spec = SUPPORTED_PROVIDERS[payload.provider]

    # Provider-specific validation
    if spec["needs_base_url"] and payload.provider != "ollama" and not (payload.base_url or "").strip():
        return {
            "ok": False,
            "error": f"{spec['label']} requires a base URL (e.g. http://localhost:11434 for Ollama).",
        }
    # Ollama is the only one that doesn't need a key
    if payload.provider != "ollama" and not (payload.key or "").strip():
        return {
            "ok": False,
            "error": f"{spec['label']} requires an API key. Sign up at {spec['signup_url']}",
        }

    # Persist
    set_key("ai_provider", payload.provider)
    if payload.key:
        set_key("ai_key", payload.key.strip())
    elif payload.provider == "ollama":
        delete_key("ai_key")  # Ollama doesn't use a key
    set_key("ai_model", (payload.model or "").strip())
    set_key("ai_base_url", (payload.base_url or "").strip())

    cfg = pick_provider()
    return {
        "ok":         True,
        "configured": cfg is not None,
        "resolved":   {
            "provider": cfg.name,
            "model":    cfg.model,
            "label":    cfg.label,
        } if cfg else None,
    }


class AITestIn(BaseModel):
    # If empty, uses currently-saved config
    provider: Optional[str] = Field("", max_length=30)
    key:      Optional[str] = Field("", max_length=500)
    model:    Optional[str] = Field("", max_length=200)
    base_url: Optional[str] = Field("", max_length=500)


@router.post("/ai/test")
async def test_config(payload: AITestIn) -> dict:
    """Ping the provider to confirm the key works.

    If `provider` is empty, tests the currently-saved configuration.
    """
    if payload.provider:
        # Test with provided fields (used by "Test" button next to inputs)
        return await test_connection(
            provider_name=payload.provider,
            api_key=payload.key or "",
            model=payload.model or "",
            base_url=payload.base_url or "",
        )
    # No provider specified — test the currently-saved config
    cfg = pick_provider()
    if not cfg:
        return {"ok": False, "error": "No AI provider configured yet."}
    return await test_connection(
        provider_name=cfg.name,
        api_key=cfg.api_key or "",
        # cfg.model already has prefix; strip it so test_connection re-adds it cleanly
        model=cfg.model,
        base_url=cfg.base_url or "",
    )


@router.delete("/ai/config")
async def delete_config() -> dict:
    """Wipe the AI configuration."""
    for k in ("ai_provider", "ai_key", "ai_model", "ai_base_url"):
        delete_key(k)
    return {"ok": True}
