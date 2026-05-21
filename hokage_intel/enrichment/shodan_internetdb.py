"""Shodan InternetDB. Free, no key. No auth tier exists."""
from __future__ import annotations

from .base import EnrichmentBackend, EnrichmentResult, register
from ..utils.http import http_get


class ShodanInternetDBBackend(EnrichmentBackend):
    name = "shodan_internetdb"
    label = "Shodan InternetDB"
    supported_types = ("ip",)
    homepage = "https://internetdb.shodan.io/"

    async def run(self, ioc_type, ioc_value, api_key):
        url = f"https://internetdb.shodan.io/{ioc_value}"
        resp = await http_get(self.name, url)
        link = f"https://www.shodan.io/host/{ioc_value}"

        if resp is None:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="error", layer="api", message="Network timeout.",
            )
        if resp.status_code == 404:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="not_found", layer="api", external_link=link,
                message="No exposed services seen.",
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

        ports = payload.get("ports") or []
        cpes = payload.get("cpes") or []
        vulns = payload.get("vulns") or []
        hostnames = payload.get("hostnames") or []
        tags = payload.get("tags") or []

        if vulns:
            severity = "high"
        elif tags or len(ports) > 5:
            severity = "medium"
        else:
            severity = "info"

        return EnrichmentResult(
            tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
            status="ok", layer="api",
            data={
                "ports": ports,
                "cpes": cpes,
                "vulns": vulns,
                "hostnames": hostnames,
                "tags": tags,
            },
            severity=severity,
            external_link=link,
        )


register(ShodanInternetDBBackend())
