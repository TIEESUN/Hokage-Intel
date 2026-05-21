"""
Ransomware.live free public endpoints.

Used here for IOC enrichment (search domain or group).
The dedicated ingestion job (recent victims feed) lives in
hokage_intel/ingestion/ransomware.py.
"""
from __future__ import annotations

from .base import EnrichmentBackend, EnrichmentResult, register
from ..utils.http import http_get


class RansomwareLiveBackend(EnrichmentBackend):
    name = "ransomware_live"
    label = "Ransomware.live"
    supported_types = ("domain",)
    homepage = "https://www.ransomware.live/"
    signup_url = "https://www.ransomware.live/login"

    async def run(self, ioc_type, ioc_value, api_key):
        # Free public endpoint: search victims by domain
        url = f"https://api.ransomware.live/v2/searchvictims/{ioc_value}"
        headers = {}
        if api_key:
            headers["X-Api-Key"] = api_key

        resp = await http_get(self.name, url, headers=headers)
        link = f"https://www.ransomware.live/?id=victims&query={ioc_value}"

        if resp is None:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="error", layer="api", message="Network timeout.",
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
            items = resp.json()
        except Exception:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="error", layer="api", message="Invalid JSON.",
            )

        if not items:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="not_found", layer="api", external_link=link,
            )

        return EnrichmentResult(
            tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
            status="ok", layer="api",
            data={
                "victim_count": len(items),
                "victims": [
                    {
                        "victim": v.get("victim"),
                        "group": v.get("group_name"),
                        "country": v.get("country"),
                        "discovered": v.get("discovered"),
                        "attackdate": v.get("attackdate"),
                        "description": (v.get("description") or "")[:300],
                    }
                    for v in items[:10]
                ],
            },
            severity="critical" if items else "info",
            score=90 if items else None,
            external_link=link,
        )


register(RansomwareLiveBackend())
