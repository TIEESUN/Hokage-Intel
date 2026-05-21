"""
Base enrichment infrastructure.

Each backend subclasses EnrichmentBackend and registers itself.
The registry is consulted by the /api/enrich endpoint.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Awaitable, Callable

from ..config import TOOL_HAS_AUTH_TIER, TOOL_REQUIRES_KEY
from ..utils.http import cache_get, cache_set
from ..utils.keys import get_key


@dataclass
class EnrichmentResult:
    tool: str
    ioc_type: str
    ioc_value: str
    status: str        # "ok" | "not_found" | "needs_key" | "error" | "rate_limited"
    layer: str         # "api" | "cache"
    data: dict = field(default_factory=dict)
    external_link: str | None = None
    message: str | None = None
    severity: str = "info"
    score: int | None = None  # 0-100 risk score where applicable

    def to_dict(self) -> dict:
        return asdict(self)


class EnrichmentBackend:
    """Subclass and override: name, supported_types, run()."""

    name: str = ""
    label: str = ""
    supported_types: tuple[str, ...] = ()
    homepage: str = ""
    signup_url: str = ""

    @property
    def requires_key(self) -> bool:
        return TOOL_REQUIRES_KEY.get(self.name, False)

    @property
    def has_auth_tier(self) -> bool:
        return TOOL_HAS_AUTH_TIER.get(self.name, False)

    def supports(self, ioc_type: str) -> bool:
        return ioc_type in self.supported_types

    async def enrich(self, ioc_type: str, ioc_value: str) -> EnrichmentResult:
        """Cache-aware wrapper around run()."""
        ioc_value_norm = ioc_value.strip()
        if not ioc_value_norm:
            return EnrichmentResult(
                tool=self.name,
                ioc_type=ioc_type,
                ioc_value=ioc_value,
                status="error",
                layer="api",
                message="Empty IOC value.",
            )

        # 1. Cache
        cached = cache_get(self.name, ioc_type, ioc_value_norm)
        if cached is not None:
            cached["layer"] = "cache"
            return EnrichmentResult(**cached)

        # 2. Key check (if required)
        api_key = get_key(self.name)
        if self.requires_key and not api_key:
            return EnrichmentResult(
                tool=self.name,
                ioc_type=ioc_type,
                ioc_value=ioc_value_norm,
                status="needs_key",
                layer="api",
                message=f"This tool requires a free {self.label} API key. Add one in Settings.",
                external_link=self.signup_url,
            )

        # 3. Run real backend
        try:
            result = await self.run(ioc_type, ioc_value_norm, api_key)
        except Exception as e:
            return EnrichmentResult(
                tool=self.name,
                ioc_type=ioc_type,
                ioc_value=ioc_value_norm,
                status="error",
                layer="api",
                message=f"{type(e).__name__}: {e}",
            )

        # 4. Cache successful results (incl. not_found — saves repeated calls)
        if result.status in ("ok", "not_found"):
            cache_set(self.name, ioc_type, ioc_value_norm, result.to_dict())

        return result

    async def run(
        self, ioc_type: str, ioc_value: str, api_key: str | None
    ) -> EnrichmentResult:
        raise NotImplementedError


# --- Registry --------------------------------------------------------

registry: dict[str, EnrichmentBackend] = {}


def register(backend: EnrichmentBackend) -> EnrichmentBackend:
    registry[backend.name] = backend
    return backend


def list_backends() -> list[dict]:
    out = []
    for name, b in registry.items():
        out.append({
            "name": name,
            "label": b.label,
            "supported_types": list(b.supported_types),
            "requires_key": b.requires_key,
            "has_auth_tier": b.has_auth_tier,
            "signup_url": b.signup_url,
            "homepage": b.homepage,
        })
    return out


def get_backends_for(ioc_type: str) -> list[EnrichmentBackend]:
    return [b for b in registry.values() if b.supports(ioc_type)]
