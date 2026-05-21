"""AlienVault OTX. Free, key recommended for higher rate."""
from __future__ import annotations

from .base import EnrichmentBackend, EnrichmentResult, register
from ..utils.http import http_get


class AlienVaultOTXBackend(EnrichmentBackend):
    name = "alienvault_otx"
    label = "AlienVault OTX"
    supported_types = ("ip", "domain", "url", "md5", "sha1", "sha256", "cve")
    homepage = "https://otx.alienvault.com/"
    signup_url = "https://otx.alienvault.com/api"

    _BASE = "https://otx.alienvault.com/api/v1/indicators"
    _PATHS = {
        "ip": "IPv4/{value}/general",
        "domain": "domain/{value}/general",
        "url": "url/{value}/general",
        "md5": "file/{value}/general",
        "sha1": "file/{value}/general",
        "sha256": "file/{value}/general",
        "cve": "cve/{value}/general",
    }
    _LINKS = {
        "ip": "https://otx.alienvault.com/indicator/ip/{value}",
        "domain": "https://otx.alienvault.com/indicator/domain/{value}",
        "url": "https://otx.alienvault.com/indicator/url/{value}",
        "md5": "https://otx.alienvault.com/indicator/file/{value}",
        "sha1": "https://otx.alienvault.com/indicator/file/{value}",
        "sha256": "https://otx.alienvault.com/indicator/file/{value}",
        "cve": "https://otx.alienvault.com/indicator/cve/{value}",
    }

    async def run(self, ioc_type, ioc_value, api_key):
        path = self._PATHS[ioc_type].format(value=ioc_value)
        url = f"{self._BASE}/{path}"
        link = self._LINKS[ioc_type].format(value=ioc_value)

        headers = {}
        if api_key:
            headers["X-OTX-API-KEY"] = api_key

        resp = await http_get(self.name, url, headers=headers)
        if resp is None:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="error", layer="api", message="Network timeout.",
            )
        if resp.status_code in (401, 403):
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="needs_key", layer="api",
                message="OTX rejected the API key.",
            )
        if resp.status_code == 404:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="not_found", layer="api", external_link=link,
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

        pulse_info = payload.get("pulse_info", {}) or {}
        pulse_count = int(pulse_info.get("count", 0))
        pulses = pulse_info.get("pulses", [])[:5]

        if pulse_count >= 10:
            severity = "high"
        elif pulse_count >= 1:
            severity = "medium"
        else:
            severity = "info"

        return EnrichmentResult(
            tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
            status="ok", layer="api",
            data={
                "pulse_count": pulse_count,
                "pulses": [
                    {
                        "name": p.get("name"),
                        "id": p.get("id"),
                        "tags": p.get("tags", []),
                        "adversary": p.get("adversary"),
                        "modified": p.get("modified"),
                    }
                    for p in pulses
                ],
                "reputation": payload.get("reputation"),
                "country_code": payload.get("country_code") or payload.get("country_name"),
                "asn": payload.get("asn"),
            },
            severity=severity,
            external_link=link,
        )


register(AlienVaultOTXBackend())
