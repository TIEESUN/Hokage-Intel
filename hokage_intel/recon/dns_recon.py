"""
DNS record recon.

Uses dnspython to query A/AAAA/MX/NS/TXT/CNAME/SOA/CAA records.
Resilient: each record type query is independent so one timeout doesn't
poison the rest.
"""
from __future__ import annotations

import asyncio

import dns.resolver
import dns.exception

from ..utils.timing import now_iso


_RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA")


def _query_sync(name: str, rtype: str) -> list[str]:
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 4
        resolver.lifetime = 6
        ans = resolver.resolve(name, rtype)
        out = []
        for r in ans:
            text = r.to_text()
            # Strip surrounding quotes from TXT records
            if rtype == "TXT":
                text = text.strip().strip('"')
            out.append(text)
        return out
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return []
    except dns.exception.Timeout:
        return []
    except Exception:
        return []


async def query_dns(domain: str) -> dict:
    domain = (domain or "").strip().lower().lstrip("*.")
    if not domain or "." not in domain:
        return {"ok": False, "error": "Invalid domain.", "target": domain}

    loop = asyncio.get_running_loop()
    tasks = [
        loop.run_in_executor(None, _query_sync, domain, t)
        for t in _RECORD_TYPES
    ]
    results = await asyncio.gather(*tasks)

    out = {}
    total = 0
    for rtype, vals in zip(_RECORD_TYPES, results):
        if vals:
            out[rtype] = vals
            total += len(vals)

    return {
        "ok": True,
        "target": domain,
        "count": total,
        "data": out,
        "record_types_queried": list(_RECORD_TYPES),
        "checked_at": now_iso(),
    }
