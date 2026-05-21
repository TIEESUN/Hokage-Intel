"""
Feodo Tracker (abuse.ch).

Free, no key. Pulls the C2 IP block list and checks our IOC against it.
List is cached at module level for 1h to avoid re-downloading.
"""
from __future__ import annotations

import time
from typing import Optional

from .base import EnrichmentBackend, EnrichmentResult, register
from ..utils.http import http_get


class _FeodoCache:
    fetched_at: float = 0.0
    blocklist: dict[str, dict] = {}


_FEED = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"


async def _refresh_blocklist() -> bool:
    if _FeodoCache.blocklist and (time.time() - _FeodoCache.fetched_at) < 3600:
        return True
    resp = await http_get("feodo_tracker", _FEED)
    if resp is None or resp.status_code != 200:
        return False
    try:
        items = resp.json()
    except Exception:
        return False
    bl: dict[str, dict] = {}
    for entry in items:
        ip = entry.get("ip_address")
        if ip:
            bl[ip] = entry
    _FeodoCache.blocklist = bl
    _FeodoCache.fetched_at = time.time()
    return True


class FeodoTrackerBackend(EnrichmentBackend):
    name = "feodo_tracker"
    label = "Feodo Tracker"
    supported_types = ("ip",)
    homepage = "https://feodotracker.abuse.ch/"

    async def run(self, ioc_type, ioc_value, api_key):
        ok = await _refresh_blocklist()
        link = f"https://feodotracker.abuse.ch/browse/host/{ioc_value}/"
        if not ok:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="error", layer="api",
                message="Could not fetch Feodo blocklist.",
            )
        match = _FeodoCache.blocklist.get(ioc_value)
        if not match:
            return EnrichmentResult(
                tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
                status="not_found", layer="api", external_link=link,
                data={"on_blocklist": False},
            )
        return EnrichmentResult(
            tool=self.name, ioc_type=ioc_type, ioc_value=ioc_value,
            status="ok", layer="api",
            data={
                "on_blocklist": True,
                "first_seen": match.get("first_seen"),
                "last_online": match.get("last_online"),
                "malware": match.get("malware"),
                "as_number": match.get("as_number"),
                "as_name": match.get("as_name"),
                "country": match.get("country"),
                "port": match.get("port"),
            },
            severity="critical",
            score=95,
            external_link=link,
        )


register(FeodoTrackerBackend())
