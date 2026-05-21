"""AbuseIPDB v2 enrichment. Free: 1,000/day."""
from __future__ import annotations

from .base import EnrichmentBackend, EnrichmentResult, register
from ..utils.http import http_get


class AbuseIPDBBackend(EnrichmentBackend):
    name = "abuseipdb"
    label = "AbuseIPDB"
    supported_types = ("ip",)
    homepage = "https://www.abuseipdb.com/"
    signup_url = "https://www.abuseipdb.com/account/api"

    async def run(self, ioc_type, ioc_value, api_key):
        resp = await http_get(
            self.name,
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": api_key or "", "Accept": "application/json"},
            params={"ipAddress": ioc_value, "maxAgeInDays": 90, "verbose": ""},
        )
        link = f"https://www.abuseipdb.com/check/{ioc_value}"

        if resp is None:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="error", layer="api", message="Network timeout.",
            )
        if resp.status_code == 401:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="needs_key", layer="api",
                message="AbuseIPDB rejected the API key.",
            )
        if resp.status_code == 429:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="rate_limited", layer="api",
                message="AbuseIPDB rate limit hit.",
            )
        if resp.status_code != 200:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="error", layer="api", message=f"HTTP {resp.status_code}",
            )

        try:
            payload = resp.json().get("data", {})
        except Exception:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="error", layer="api", message="Invalid JSON.",
            )

        score = int(payload.get("abuseConfidenceScore", 0))
        if score >= 80:
            severity = "critical"
        elif score >= 50:
            severity = "high"
        elif score >= 20:
            severity = "medium"
        elif score > 0:
            severity = "low"
        else:
            severity = "info"

        data = {
            "abuse_confidence": score,
            "country_code": payload.get("countryCode"),
            "country_name": payload.get("countryName"),
            "isp": payload.get("isp"),
            "domain": payload.get("domain"),
            "usage_type": payload.get("usageType"),
            "is_tor": payload.get("isTor"),
            "is_public": payload.get("isPublic"),
            "total_reports": payload.get("totalReports"),
            "last_reported_at": payload.get("lastReportedAt"),
            "reports": (payload.get("reports") or [])[:5],
        }

        return EnrichmentResult(
            tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
            status="ok", layer="api", data=data, severity=severity, score=score,
            external_link=link,
        )


register(AbuseIPDBBackend())
