"""
Provider-agnostic LLM router.

There's ONE AI configuration: a chosen provider + an API key + (optionally) a
custom model name. The user picks whichever provider they have access to. We
default the model per provider but let users override if they want a different
tier (e.g. gemini-2.5-pro vs gemini-2.5-flash).

Storage (api_keys table):
  tool='ai_provider'  → provider name string ('anthropic'/'openai'/'gemini'/'groq'/'xai'/'openrouter'/'ollama'/'custom')
  tool='ai_key'       → the API key
  tool='ai_model'     → optional override model string
  tool='ai_base_url'  → optional override base URL (used for OpenRouter / Ollama / custom OpenAI-compat)

We always go through LiteLLM so model strings are LiteLLM-canonical (e.g.
'gemini/gemini-2.5-flash', 'anthropic/claude-haiku-4-5-20251001').

If no provider is configured, `pick_provider()` returns None — every feature
that needs the LLM (e.g. campaign generator) gracefully shows "configure on
/settings first".
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Optional

from ..utils.keys import get_key

log = logging.getLogger(__name__)


# Catalogue of supported providers + default models.
#
# `model_template` is the LiteLLM-format default model. Users can override
# this via the ai_model setting. We pick fast/cheap defaults — analysts can
# pick a heavier model in settings if they need more quality.
#
# `web_search` indicates whether the provider supports first-class web search
# inside the chat completion call. Used by the campaign generator to decide
# whether to call out to a search tool or rely on training data.
SUPPORTED_PROVIDERS = {
    "anthropic": {
        "label":         "Anthropic Claude",
        "default_model": "claude-haiku-4-5-20251001",
        "model_prefix":  "anthropic/",
        "web_search":    True,
        "signup_url":    "https://console.anthropic.com/",
        "needs_base_url": False,
        "example_models": [
            "claude-haiku-4-5-20251001",
            "claude-sonnet-4-6",
            "claude-opus-4-6",
        ],
    },
    "openai": {
        "label":         "OpenAI",
        "default_model": "gpt-4o-mini",
        "model_prefix":  "openai/",
        "web_search":    True,
        "signup_url":    "https://platform.openai.com/",
        "needs_base_url": False,
        "example_models": [
            "gpt-4o-mini",
            "gpt-4o",
            "gpt-4.1-mini",
        ],
    },
    "gemini": {
        "label":         "Google Gemini",
        "default_model": "gemini-2.5-flash",
        "model_prefix":  "gemini/",
        "web_search":    True,
        "signup_url":    "https://aistudio.google.com/apikey",
        "needs_base_url": False,
        "example_models": [
            "gemini-2.5-flash",
            "gemini-2.5-flash-lite",
            "gemini-2.5-pro",
        ],
    },
    "groq": {
        "label":         "Groq",
        "default_model": "llama-3.3-70b-versatile",
        "model_prefix":  "groq/",
        "web_search":    False,
        "signup_url":    "https://console.groq.com/keys",
        "needs_base_url": False,
        "example_models": [
            "llama-3.3-70b-versatile",
            "llama-3.1-8b-instant",
            "mixtral-8x7b-32768",
        ],
    },
    "xai": {
        "label":         "xAI (Grok)",
        "default_model": "grok-4",
        "model_prefix":  "xai/",
        "web_search":    True,
        "signup_url":    "https://console.x.ai/",
        "needs_base_url": False,
        "example_models": ["grok-4", "grok-4-fast", "grok-3"],
    },
    "openrouter": {
        "label":         "OpenRouter (any model)",
        "default_model": "anthropic/claude-haiku-4-5",
        "model_prefix":  "openrouter/",
        "web_search":    False,  # depends on underlying model
        "signup_url":    "https://openrouter.ai/keys",
        "needs_base_url": False,
        "example_models": [
            "anthropic/claude-haiku-4-5",
            "google/gemini-2.5-flash",
            "openai/gpt-4o-mini",
        ],
    },
    "ollama": {
        "label":         "Ollama (local, no key)",
        "default_model": "llama3.1",
        "model_prefix":  "ollama/",
        "web_search":    False,
        "signup_url":    "https://ollama.com/download",
        "needs_base_url": True,  # http://localhost:11434
        "example_models": ["llama3.1", "qwen2.5", "mistral"],
    },
    "custom": {
        "label":         "Custom OpenAI-compatible",
        "default_model": "gpt-4o-mini",
        "model_prefix":  "openai/",
        "web_search":    False,
        "signup_url":    "",
        "needs_base_url": True,
        "example_models": [],
    },
}


@dataclass
class ProviderConfig:
    name:     str               # 'anthropic' / 'openai' / etc.
    label:    str               # human-readable
    model:    str               # full LiteLLM-format model string
    api_key:  Optional[str]     # None for Ollama
    base_url: Optional[str]     # only for ollama / custom / openrouter override
    supports_web_search: bool


def pick_provider() -> Optional[ProviderConfig]:
    """Return the configured AI provider, or None if not set up.

    Reads from api_keys table:
      ai_provider → provider name
      ai_key      → api key
      ai_model    → optional model override (just the suffix, e.g. 'gemini-2.5-pro')
      ai_base_url → optional base URL override
    """
    provider = get_key("ai_provider")
    if not provider:
        return None
    provider = provider.strip().lower()
    if provider not in SUPPORTED_PROVIDERS:
        log.warning("[ai] unknown provider configured: %r", provider)
        return None

    spec = SUPPORTED_PROVIDERS[provider]
    api_key = get_key("ai_key")
    base_url = get_key("ai_base_url") or None

    if provider == "ollama":
        # Ollama doesn't need an API key but does need a base URL
        if not base_url:
            base_url = "http://localhost:11434"
    elif provider == "custom" and not base_url:
        # custom OpenAI-compatible MUST have a base URL
        log.warning("[ai] custom provider needs a base URL")
        return None
    elif not api_key:
        # All others need an API key
        return None

    # Resolve the actual model string
    model_override = (get_key("ai_model") or "").strip()
    raw_model = model_override or spec["default_model"]
    # If the user pre-pended the prefix themselves, don't double it
    if raw_model.startswith(spec["model_prefix"]):
        model = raw_model
    else:
        model = spec["model_prefix"] + raw_model

    return ProviderConfig(
        name=provider,
        label=spec["label"],
        model=model,
        api_key=api_key,
        base_url=base_url,
        supports_web_search=spec["web_search"],
    )


def is_configured() -> bool:
    return pick_provider() is not None


def provider_catalog() -> list[dict]:
    """List of supported providers for the settings UI."""
    return [
        {
            "name":           name,
            "label":          spec["label"],
            "default_model":  spec["default_model"],
            "example_models": spec["example_models"],
            "needs_base_url": spec["needs_base_url"],
            "web_search":     spec["web_search"],
            "signup_url":     spec["signup_url"],
        }
        for name, spec in SUPPORTED_PROVIDERS.items()
    ]


async def test_connection(provider_name: str, api_key: str, model: str = "", base_url: str = "") -> dict:
    """Ping the provider with a 1-token prompt to validate the key.

    Returns:
        {ok: bool, model_used: str, error: str | None, response_preview: str | None}
    """
    if provider_name not in SUPPORTED_PROVIDERS:
        return {"ok": False, "error": f"Unknown provider: {provider_name}"}
    spec = SUPPORTED_PROVIDERS[provider_name]
    full_model = (model or spec["default_model"]).strip()
    if not full_model.startswith(spec["model_prefix"]):
        full_model = spec["model_prefix"] + full_model

    try:
        import litellm
    except ImportError:
        return {
            "ok": False,
            "error": "LiteLLM not installed. Add `litellm>=1.40.0` to requirements.txt and reinstall.",
        }

    kwargs = {
        "model":      full_model,
        "messages":   [{"role": "user", "content": "Reply with the single word: OK"}],
        "max_tokens": 10,
        "timeout":    20,
    }
    if spec["needs_base_url"] or base_url:
        kwargs["api_base"] = base_url or "http://localhost:11434"
    if api_key:
        kwargs["api_key"] = api_key

    try:
        resp = await litellm.acompletion(**kwargs)
        content = (resp.choices[0].message.content or "").strip()
        return {
            "ok":               True,
            "model_used":       full_model,
            "response_preview": content[:100],
            "error":            None,
        }
    except Exception as e:
        # LiteLLM exceptions tend to be wordy — extract the gist
        msg = str(e)
        if "AuthenticationError" in msg or "401" in msg or "invalid_api_key" in msg.lower():
            err = "Authentication failed — check the API key."
        elif "NotFoundError" in msg or "model_not_found" in msg.lower():
            err = f"Model '{full_model}' not available on this account."
        elif "BadRequestError" in msg:
            err = "Bad request — try a different model name."
        elif "ConnectError" in msg or "timeout" in msg.lower():
            err = "Could not connect to provider. Check internet/base URL."
        else:
            err = msg[:300]
        return {"ok": False, "model_used": full_model, "error": err}
