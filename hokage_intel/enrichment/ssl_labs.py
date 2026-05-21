"""
SSL Labs API.

Free, no key. We use fromCache=on,startNew=off to fetch any existing scan
without firing a fresh one (which would burn quota and take 60+s). If the
analyst wants to *force* a fresh scan, they can use the dedicated
/api/cert/sslscan?force=1 endpoint in the cert module.
"""
from __future__ import annotations

from .base import EnrichmentBackend, EnrichmentResult, register
from ..utils.http import http_get


class SSLLabsBackend(EnrichmentBackend):
    name = "ssl_labs"
    label = "SSL Labs"
    supported_types = ("domain",)
    homepage = "https://www.ssllabs.com/ssltest/"

    async def run(self, ioc_type, ioc_value, api_key):
        url = "https://api.ssllabs.com/api/v3/analyze"
        link = f"https://www.ssllabs.com/ssltest/analyze.html?d={ioc_value}"

        resp = await http_get(
            self.name, url,
            params={
                "host": ioc_value,
                "fromCache": "on",
                "all": "done",
                "maxAge": "24",
            },
        )
        if resp is None:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="error", layer="api", message="Network timeout.",
            )
        if resp.status_code == 429:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="rate_limited", layer="api",
                message="SSL Labs rate limit (25/day on free tier).",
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

        status = payload.get("status")
        if status in ("DNS", "IN_PROGRESS"):
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="ok", layer="api",
                data={"status": status, "message": "Scan in progress — try again in 60s."},
                external_link=link,
            )
        if status == "ERROR":
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="error", layer="api",
                message=payload.get("statusMessage") or "Unknown SSL Labs error",
            )

        endpoints = payload.get("endpoints", []) or []
        grades = [ep.get("grade") for ep in endpoints if ep.get("grade")]
        worst_grade = sorted(grades)[-1] if grades else None

        if worst_grade in ("F", "T"):
            severity = "high"
        elif worst_grade in ("C", "D"):
            severity = "medium"
        elif worst_grade in ("A+", "A", "A-", "B"):
            severity = "info"
        else:
            severity = "info"

        return EnrichmentResult(
            tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
            status="ok", layer="api",
            data={
                "host": payload.get("host"),
                "status": status,
                "test_time": payload.get("testTime"),
                "endpoints": [
                    {
                        "ipAddress": ep.get("ipAddress"),
                        "grade": ep.get("grade"),
                        "hasWarnings": ep.get("hasWarnings"),
                        "isExceptional": ep.get("isExceptional"),
                    }
                    for ep in endpoints
                ],
            },
            severity=severity,
            external_link=link,
        )


register(SSLLabsBackend())
