"""ThreatFox (abuse.ch). Free with optional Auth-Key."""
from __future__ import annotations

from .base import EnrichmentBackend, EnrichmentResult, register
from ..utils.http import http_post


class ThreatFoxBackend(EnrichmentBackend):
    name = "threatfox"
    label = "ThreatFox"
    supported_types = ("ip", "domain", "url", "md5", "sha256")
    homepage = "https://threatfox.abuse.ch/"
    signup_url = "https://auth.abuse.ch/"

    async def run(self, ioc_type, ioc_value, api_key):
        url = "https://threatfox-api.abuse.ch/api/v1/"
        headers = {}
        if api_key:
            headers["Auth-Key"] = api_key

        link = f"https://threatfox.abuse.ch/browse.php?search=ioc:{ioc_value}"

        resp = await http_post(
            self.name, url,
            headers=headers,
            json_body={"query": "search_ioc", "search_term": ioc_value},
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
        if status == "no_result":
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="not_found", layer="api", external_link=link,
            )
        if status != "ok":
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="error", layer="api", message=str(status),
            )

        items = payload.get("data", [])[:20]
        threats = sorted({i.get("threat_type") for i in items if i.get("threat_type")})
        malwares = sorted({i.get("malware") for i in items if i.get("malware")})

        return EnrichmentResult(
            tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
            status="ok", layer="api",
            data={
                "match_count": len(items),
                "threat_types": list(threats),
                "malware_families": list(malwares),
                "items": [
                    {
                        "ioc": i.get("ioc"),
                        "ioc_type": i.get("ioc_type"),
                        "threat_type": i.get("threat_type"),
                        "malware": i.get("malware"),
                        "malware_alias": i.get("malware_alias"),
                        "confidence_level": i.get("confidence_level"),
                        "first_seen": i.get("first_seen"),
                        "last_seen": i.get("last_seen"),
                        "reporter": i.get("reporter"),
                        "tags": i.get("tags"),
                    }
                    for i in items
                ],
            },
            severity="high" if items else "info",
            score=85 if items else None,
            external_link=link,
        )


register(ThreatFoxBackend())
