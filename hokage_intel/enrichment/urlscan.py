"""URLscan.io. Free with key. Search-only here, no submit (avoids accidental scans)."""
from __future__ import annotations

import urllib.parse

from .base import EnrichmentBackend, EnrichmentResult, register
from ..utils.http import http_get


class URLScanBackend(EnrichmentBackend):
    name = "urlscan"
    label = "URLscan.io"
    supported_types = ("url", "domain", "ip")
    homepage = "https://urlscan.io/"
    signup_url = "https://urlscan.io/user/signup/"

    async def run(self, ioc_type, ioc_value, api_key):
        if ioc_type == "url":
            q = f'page.url:"{ioc_value}"'
        elif ioc_type == "domain":
            q = f'page.domain:"{ioc_value}"'
        else:
            q = f'page.ip:"{ioc_value}"'

        url = "https://urlscan.io/api/v1/search/"
        resp = await http_get(
            self.name, url,
            headers={"API-Key": api_key or ""},
            params={"q": q, "size": 10},
        )
        link = f"https://urlscan.io/search/#{urllib.parse.quote(q)}"

        if resp is None:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="error", layer="api", message="Network timeout.",
            )
        if resp.status_code in (401, 403):
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="needs_key", layer="api",
                message="URLscan rejected the API key.",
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

        results = payload.get("results", []) or []
        total = int(payload.get("total", 0))
        if total == 0:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="not_found", layer="api", external_link=link,
            )

        malicious_seen = sum(
            1 for r in results
            if (r.get("verdicts", {}).get("overall", {}).get("malicious"))
        )
        if malicious_seen >= 3:
            severity = "high"
        elif malicious_seen >= 1:
            severity = "medium"
        else:
            severity = "info"

        return EnrichmentResult(
            tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
            status="ok", layer="api",
            data={
                "total_scans": total,
                "malicious_scans": malicious_seen,
                "results": [
                    {
                        "task_url": r.get("task", {}).get("url"),
                        "page_url": r.get("page", {}).get("url"),
                        "domain": r.get("page", {}).get("domain"),
                        "ip": r.get("page", {}).get("ip"),
                        "country": r.get("page", {}).get("country"),
                        "malicious": r.get("verdicts", {}).get("overall", {}).get("malicious"),
                        "screenshot": r.get("screenshot"),
                        "result": r.get("result"),
                        "scan_date": r.get("task", {}).get("time"),
                    }
                    for r in results[:10]
                ],
            },
            severity=severity,
            external_link=link,
        )


register(URLScanBackend())
