"""IPinfo Lite token API. Unlimited free with token."""
from __future__ import annotations

from .base import EnrichmentBackend, EnrichmentResult, register
from ..utils.http import http_get


class IPinfoLiteBackend(EnrichmentBackend):
    name = "ipinfo_lite"
    label = "IPinfo Lite"
    supported_types = ("ip",)
    homepage = "https://ipinfo.io/"
    signup_url = "https://ipinfo.io/signup"

    async def run(self, ioc_type, ioc_value, api_key):
        url = f"https://api.ipinfo.io/lite/{ioc_value}"
        resp = await http_get(
            self.name, url, params={"token": api_key} if api_key else None,
        )
        link = f"https://ipinfo.io/{ioc_value}"

        if resp is None:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="error", layer="api", message="Network timeout.",
            )
        if resp.status_code in (401, 403):
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="needs_key", layer="api",
                message="IPinfo rejected the token.",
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

        data = {
            "ip": payload.get("ip"),
            "asn": payload.get("asn"),
            "as_name": payload.get("as_name"),
            "as_domain": payload.get("as_domain"),
            "country_code": payload.get("country_code"),
            "country": payload.get("country"),
            "continent": payload.get("continent"),
        }

        return EnrichmentResult(
            tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
            status="ok", layer="api", data=data, severity="info",
            external_link=link,
        )


register(IPinfoLiteBackend())
