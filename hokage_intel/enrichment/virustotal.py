"""VirusTotal v3 enrichment. Free: 500/day, 4/min."""
from __future__ import annotations

from .base import EnrichmentBackend, EnrichmentResult, register
from ..utils.http import http_get


class VirusTotalBackend(EnrichmentBackend):
    name = "virustotal"
    label = "VirusTotal"
    supported_types = ("ip", "domain", "url", "md5", "sha1", "sha256")
    homepage = "https://www.virustotal.com/"
    signup_url = "https://www.virustotal.com/gui/join-us"

    _ENDPOINTS = {
        "ip": "https://www.virustotal.com/api/v3/ip_addresses/{value}",
        "domain": "https://www.virustotal.com/api/v3/domains/{value}",
        "md5": "https://www.virustotal.com/api/v3/files/{value}",
        "sha1": "https://www.virustotal.com/api/v3/files/{value}",
        "sha256": "https://www.virustotal.com/api/v3/files/{value}",
    }

    _LINK = {
        "ip": "https://www.virustotal.com/gui/ip-address/{value}",
        "domain": "https://www.virustotal.com/gui/domain/{value}",
        "url": "https://www.virustotal.com/gui/url/{value}",
        "md5": "https://www.virustotal.com/gui/file/{value}",
        "sha1": "https://www.virustotal.com/gui/file/{value}",
        "sha256": "https://www.virustotal.com/gui/file/{value}",
    }

    async def run(self, ioc_type, ioc_value, api_key):
        import base64
        if ioc_type == "url":
            url_id = base64.urlsafe_b64encode(ioc_value.encode()).decode().rstrip("=")
            api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        else:
            api_url = self._ENDPOINTS[ioc_type].format(value=ioc_value)

        resp = await http_get(
            self.name, api_url, headers={"x-apikey": api_key or ""}
        )
        if resp is None:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="error", layer="api", message="Network timeout.",
            )

        if resp.status_code == 401:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="needs_key", layer="api",
                message="VirusTotal rejected the API key.",
            )
        if resp.status_code == 404:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="not_found", layer="api",
                external_link=self._LINK[ioc_type].format(value=ioc_value),
            )
        if resp.status_code == 429:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="rate_limited", layer="api",
                message="VirusTotal rate limit (4/min on free tier).",
            )
        if resp.status_code != 200:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="error", layer="api",
                message=f"HTTP {resp.status_code}",
            )

        try:
            payload = resp.json().get("data", {}).get("attributes", {})
        except Exception:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="error", layer="api", message="Invalid JSON response.",
            )

        stats = payload.get("last_analysis_stats", {}) or {}
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        harmless = int(stats.get("harmless", 0))
        undetected = int(stats.get("undetected", 0))
        total = malicious + suspicious + harmless + undetected

        score = int((malicious + suspicious * 0.5) / total * 100) if total else 0
        if malicious >= 5:
            severity = "critical"
        elif malicious >= 1:
            severity = "high"
        elif suspicious >= 1:
            severity = "medium"
        else:
            severity = "info"

        data = {
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "reputation": payload.get("reputation"),
            "country": payload.get("country"),
            "asn": payload.get("asn"),
            "as_owner": payload.get("as_owner"),
            "tags": payload.get("tags", []),
            "categories": payload.get("categories", {}),
            "last_analysis_date": payload.get("last_analysis_date"),
            "names": payload.get("names", [])[:10],
            "type_description": payload.get("type_description"),
            "size": payload.get("size"),
        }

        return EnrichmentResult(
            tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
            status="ok", layer="api", data=data, severity=severity, score=score,
            external_link=self._LINK[ioc_type].format(value=ioc_value),
        )


register(VirusTotalBackend())
