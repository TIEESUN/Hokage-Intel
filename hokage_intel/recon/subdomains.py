"""
Subdomain enumeration via CT logs (crt.sh).

Pivots off all certificates ever issued for the target domain to derive its
historical and current subdomain footprint. CT logs are append-only and public,
so this catches subdomains that aren't published in DNS or robots.txt.
"""
from __future__ import annotations

from ..enrichment.crtsh import CrtShBackend
from ..utils.timing import now_iso


async def enumerate_subdomains(domain: str) -> dict:
    domain = (domain or "").strip().lower().lstrip("*.")
    if not domain or "." not in domain:
        return {"ok": False, "error": "Invalid domain.", "target": domain}

    backend = CrtShBackend()
    res = await backend.enrich("domain", domain)
    if res.status != "ok":
        return {
            "ok": False,
            "target": domain,
            "error": res.message or f"crt.sh returned {res.status}",
            "checked_at": now_iso(),
        }

    sans = res.data.get("unique_sans") or []
    # Keep only subdomains of the requested apex
    norm = []
    for s in sans:
        s = s.strip(".").lower()
        if not s:
            continue
        if s == domain or s.endswith("." + domain) or s == "*." + domain:
            norm.append(s)
    norm = sorted(set(norm))

    # Sort by depth so foo.bar.example.com appears below bar.example.com
    norm.sort(key=lambda x: (x.count("."), x))

    return {
        "ok": True,
        "target": domain,
        "count": len(norm),
        "items": norm,
        "checked_at": now_iso(),
        "source": "crt.sh CT logs",
    }
