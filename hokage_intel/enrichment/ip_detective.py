"""IP Detective. Free tier 1,000/day with key."""
from __future__ import annotations

from .base import EnrichmentBackend, EnrichmentResult, register
from ..utils.http import http_get


class IPDetectiveBackend(EnrichmentBackend):
    name = "ip_detective"
    label = "IP Detective"
    supported_types = ("ip",)
    homepage = "https://ipdetective.io/"
    signup_url = "https://ipdetective.io/dashboard"

    async def run(self, ioc_type, ioc_value, api_key):
        url = f"https://api.ipdetective.io/ip/{ioc_value}"
        resp = await http_get(
            self.name, url,
            headers={"x-api-key": api_key or ""},
        )
        link = f"https://ipdetective.io/lookup/{ioc_value}"

        if resp is None:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="error", layer="api", message="Network timeout.",
            )
        if resp.status_code in (401, 403):
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="needs_key", layer="api",
                message="IP Detective rejected the API key.",
            )
        if resp.status_code != 200:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="error", layer="api", message=f"HTTP {resp.status_code}",
            )

        try:
            payload = resp.json()
        except Exception:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="error", layer="api", message="Invalid JSON.",
            )

        bot = bool(payload.get("bot"))
        is_proxy = payload.get("type") in ("vpn", "proxy", "tor", "hosting")

        if payload.get("type") == "tor":
            severity = "high"
        elif bot or is_proxy:
            severity = "medium"
        else:
            severity = "info"

        return EnrichmentResult(
            tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
            status="ok", layer="api",
            data={
                "bot": bot,
                "type": payload.get("type"),
                "asn": payload.get("asn"),
                "country_code": payload.get("country_code"),
                "country": payload.get("country"),
            },
            severity=severity,
            external_link=link,
        )


register(IPDetectiveBackend())
