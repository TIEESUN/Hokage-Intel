"""URLhaus (abuse.ch). Free, optional auth-key for raised limits."""
from __future__ import annotations

from .base import EnrichmentBackend, EnrichmentResult, register
from ..utils.http import http_post


class URLhausBackend(EnrichmentBackend):
    name = "urlhaus"
    label = "URLhaus"
    supported_types = ("url", "domain", "ip", "md5", "sha256")
    homepage = "https://urlhaus.abuse.ch/"
    signup_url = "https://auth.abuse.ch/"

    async def run(self, ioc_type, ioc_value, api_key):
        if ioc_type == "url":
            endpoint = "https://urlhaus-api.abuse.ch/v1/url/"
            data = {"url": ioc_value}
        elif ioc_type == "domain":
            endpoint = "https://urlhaus-api.abuse.ch/v1/host/"
            data = {"host": ioc_value}
        elif ioc_type == "ip":
            endpoint = "https://urlhaus-api.abuse.ch/v1/host/"
            data = {"host": ioc_value}
        elif ioc_type in ("md5", "sha256"):
            endpoint = "https://urlhaus-api.abuse.ch/v1/payload/"
            data = {f"{ioc_type}_hash": ioc_value}
        else:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="error", layer="api", message="Unsupported type.",
            )

        headers = {}
        if api_key:
            headers["Auth-Key"] = api_key

        link = f"https://urlhaus.abuse.ch/browse.php?search={ioc_value}"

        resp = await http_post(self.name, endpoint, headers=headers, data=data)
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

        query_status = payload.get("query_status")
        if query_status == "no_results":
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="not_found", layer="api", external_link=link,
            )
        if query_status not in ("ok", None):
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="not_found" if query_status == "no_results" else "error",
                layer="api", message=str(query_status),
            )

        # Trim payload to useful fields
        urls = payload.get("urls") or []
        threat = payload.get("threat") or (urls[0].get("threat") if urls else None)
        first = payload.get("firstseen") or (urls[0].get("date_added") if urls else None)
        last = payload.get("lastseen") or (urls[-1].get("date_added") if urls else None)
        url_count = payload.get("url_count") or len(urls)

        if threat:
            severity = "critical" if "ransomware" in str(threat).lower() else "high"
        else:
            severity = "info"

        return EnrichmentResult(
            tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
            status="ok", layer="api",
            data={
                "threat": threat,
                "url_count": url_count,
                "first_seen": first,
                "last_seen": last,
                "urls": [
                    {
                        "url": u.get("url"),
                        "threat": u.get("threat"),
                        "tags": u.get("tags"),
                        "url_status": u.get("url_status"),
                        "date_added": u.get("date_added"),
                    }
                    for u in urls[:10]
                ],
                "blacklists": payload.get("blacklists"),
                "tags": payload.get("tags"),
            },
            severity=severity,
            external_link=link,
        )


register(URLhausBackend())
