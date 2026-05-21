"""YARAify (abuse.ch). Free with key."""
from __future__ import annotations

from .base import EnrichmentBackend, EnrichmentResult, register
from ..utils.http import http_post


class YARAifyBackend(EnrichmentBackend):
    name = "yaraify"
    label = "YARAify"
    supported_types = ("md5", "sha256")
    homepage = "https://yaraify.abuse.ch/"
    signup_url = "https://auth.abuse.ch/"

    async def run(self, ioc_type, ioc_value, api_key):
        url = "https://yaraify-api.abuse.ch/api/v1/"
        link = f"https://yaraify.abuse.ch/sample/{ioc_value}/"

        resp = await http_post(
            self.name, url,
            headers={"Auth-Key": api_key} if api_key else {},
            json_body={"query": "lookup_hash", "search_term": ioc_value},
        )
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
            payload = resp.json()
        except Exception:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="error", layer="api", message="Invalid JSON.",
            )

        status = payload.get("query_status")
        if status in ("no_results", "no_match"):
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="not_found", layer="api", external_link=link,
            )
        if status != "ok":
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="error", layer="api", message=str(status),
            )

        data = payload.get("data") or {}
        if isinstance(data, list):
            data = data[0] if data else {}

        return EnrichmentResult(
            tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
            status="ok", layer="api",
            data={
                "sha256": data.get("sha256_hash"),
                "yara_rules": data.get("static_results") or data.get("tasks"),
                "clamav": data.get("clamav_results"),
                "first_seen": data.get("first_seen"),
                "tags": data.get("tags"),
                "signature": data.get("signature"),
            },
            severity="high",
            score=80,
            external_link=link,
        )


register(YARAifyBackend())
