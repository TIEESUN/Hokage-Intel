"""
RDAP whois lookup.

RDAP is the IETF's modern replacement for classic whois — JSON output, no
rate limits, supported by every major TLD registry. We hit rdap.org (which
auto-routes to the right registry).

Falls back to ipinfo for IPs since RDAP for IPs goes through RIRs and gives
less analyst-friendly output.
"""
from __future__ import annotations

import ipaddress

from ..utils.http import http_get
from ..utils.timing import now_iso


async def lookup(target: str) -> dict:
    target = (target or "").strip()
    if not target:
        return {"ok": False, "error": "Empty target.", "target": target}

    # Detect IP vs domain
    try:
        ipaddress.ip_address(target)
        kind = "ip"
    except ValueError:
        kind = "domain"

    if kind == "ip":
        url = f"https://rdap.org/ip/{target}"
    else:
        url = f"https://rdap.org/domain/{target}"

    resp = await http_get("rdap", url, timeout=15.0,
                          headers={"Accept": "application/rdap+json"})
    if resp is None:
        return {"ok": False, "target": target,
                "error": "Network timeout.", "checked_at": now_iso()}
    if resp.status_code == 404:
        return {"ok": False, "target": target,
                "error": "Not registered (or RDAP service has no record).",
                "checked_at": now_iso()}
    if resp.status_code != 200:
        return {"ok": False, "target": target,
                "error": f"HTTP {resp.status_code}", "checked_at": now_iso()}

    try:
        payload = resp.json()
    except Exception:
        return {"ok": False, "target": target,
                "error": "Invalid JSON.", "checked_at": now_iso()}

    summary = _summarize_rdap(payload, kind)
    return {
        "ok": True,
        "target": target,
        "kind": kind,
        "summary": summary,
        "raw": payload,
        "checked_at": now_iso(),
        "source": "rdap.org",
    }


def _summarize_rdap(payload: dict, kind: str) -> dict:
    """Pull human-friendly fields out of the RDAP response."""
    out = {
        "name": payload.get("ldhName") or payload.get("handle") or payload.get("name"),
        "type": payload.get("objectClassName"),
        "status": payload.get("status"),
        "events": [],
        "entities": [],
        "nameservers": [],
    }

    for ev in payload.get("events", []) or []:
        out["events"].append({
            "action": ev.get("eventAction"),
            "date": ev.get("eventDate"),
        })

    for ns in payload.get("nameservers", []) or []:
        out["nameservers"].append(ns.get("ldhName"))

    for ent in payload.get("entities", []) or []:
        roles = ent.get("roles") or []
        vcard = ent.get("vcardArray") or []
        # vcardArray is ['vcard', [['fn',{},'text','Name Here'],...]]
        name = None
        org = None
        email = None
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for entry in vcard[1]:
                if isinstance(entry, list) and len(entry) >= 4:
                    field = entry[0]
                    value = entry[3]
                    if field == "fn":
                        name = value
                    elif field == "org":
                        org = value if isinstance(value, str) else (
                            value[0] if isinstance(value, list) else None
                        )
                    elif field == "email":
                        email = value
        if name or org or email:
            out["entities"].append({
                "roles": roles, "name": name,
                "org": org, "email": email,
            })

    if kind == "ip":
        out["startAddress"] = payload.get("startAddress")
        out["endAddress"] = payload.get("endAddress")
        out["country"] = payload.get("country")
        out["cidr"] = payload.get("cidr0_cidrs")
    return out
