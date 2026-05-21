"""
Have I Been Pwned breach checks.

HIBP requires a paid API key for the breach lookup endpoint (~$3.50/mo).
We provide the integration but don't ship a key — analysts paste their own
in Settings.

Returns 404 when the email isn't in any breach (good news!), 200 with breach
list when it is.
"""
from __future__ import annotations

from ..utils.http import http_get
from ..utils.keys import get_key
from ..utils.timing import now_iso


async def check_email(email: str) -> dict:
    email = (email or "").strip().lower()
    if not email or "@" not in email:
        return {"ok": False, "error": "Invalid email.", "target": email}

    api_key = get_key("hibp")
    if not api_key:
        return {
            "ok": False, "target": email,
            "error": "HIBP requires a paid API key. Add one in Settings → Other.",
            "needs_key": True,
            "signup_url": "https://haveibeenpwned.com/API/Key",
            "checked_at": now_iso(),
        }

    url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}"
    resp = await http_get(
        "hibp", url,
        headers={"hibp-api-key": api_key, "User-Agent": "Hokage-Intel"},
        params={"truncateResponse": "false"},
    )
    if resp is None:
        return {"ok": False, "target": email,
                "error": "Network timeout.", "checked_at": now_iso()}
    if resp.status_code == 401:
        return {"ok": False, "target": email,
                "error": "HIBP rejected the API key.",
                "needs_key": True, "checked_at": now_iso()}
    if resp.status_code == 404:
        return {
            "ok": True, "target": email,
            "count": 0, "items": [],
            "message": "Good news — this email was not found in any breach.",
            "checked_at": now_iso(),
            "source": "Have I Been Pwned",
        }
    if resp.status_code != 200:
        return {"ok": False, "target": email,
                "error": f"HTTP {resp.status_code}", "checked_at": now_iso()}

    try:
        breaches = resp.json()
    except Exception:
        return {"ok": False, "target": email,
                "error": "Invalid JSON.", "checked_at": now_iso()}

    items = []
    for b in breaches:
        items.append({
            "name": b.get("Name"),
            "title": b.get("Title"),
            "domain": b.get("Domain"),
            "breach_date": b.get("BreachDate"),
            "added_date": b.get("AddedDate"),
            "pwn_count": b.get("PwnCount"),
            "data_classes": b.get("DataClasses"),
            "is_verified": b.get("IsVerified"),
            "is_sensitive": b.get("IsSensitive"),
            "description": (b.get("Description") or "")[:500],
        })

    return {
        "ok": True, "target": email,
        "count": len(items), "items": items,
        "checked_at": now_iso(),
        "source": "Have I Been Pwned",
    }
