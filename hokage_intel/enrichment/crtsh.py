"""crt.sh — public CT log search. Free, no key, no auth tier."""
from __future__ import annotations

from .base import EnrichmentBackend, EnrichmentResult, register
from ..utils.http import http_get


class CrtShBackend(EnrichmentBackend):
    name = "crtsh"
    label = "crt.sh"
    supported_types = ("domain",)
    homepage = "https://crt.sh/"

    async def run(self, ioc_type, ioc_value, api_key):
        url = "https://crt.sh/"
        resp = await http_get(
            self.name, url,
            params={"q": ioc_value, "output": "json"},
            timeout=20.0,
        )
        link = f"https://crt.sh/?q={ioc_value}"

        if resp is None:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="error", layer="api", message="Network timeout.",
            )
        if resp.status_code != 200:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="error", layer="api", message=f"HTTP {resp.status_code}",
            )

        try:
            entries = resp.json()
        except Exception:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="not_found", layer="api", external_link=link,
            )

        if not entries:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="not_found", layer="api", external_link=link,
            )

        # Collapse duplicates by serial
        unique: dict[str, dict] = {}
        sans: set[str] = set()
        issuers: set[str] = set()
        for e in entries:
            serial = e.get("serial_number")
            if serial and serial not in unique:
                unique[serial] = {
                    "serial": serial,
                    "issuer": e.get("issuer_name"),
                    "common_name": e.get("common_name"),
                    "name_value": e.get("name_value"),
                    "not_before": e.get("not_before"),
                    "not_after": e.get("not_after"),
                    "id": e.get("id"),
                }
            if e.get("name_value"):
                for s in str(e["name_value"]).split("\n"):
                    s = s.strip().lower()
                    if s:
                        sans.add(s)
            if e.get("issuer_name"):
                issuers.add(e["issuer_name"])

        cert_list = list(unique.values())[:50]

        return EnrichmentResult(
            tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
            status="ok", layer="api",
            data={
                "cert_count": len(unique),
                "certs": cert_list,
                "unique_sans": sorted(sans)[:200],
                "unique_issuers": sorted(issuers),
            },
            severity="info",
            external_link=link,
        )


register(CrtShBackend())
