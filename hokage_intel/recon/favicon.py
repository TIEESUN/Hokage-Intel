"""
Favicon hash for pivot lookups.

Computes the mmh3 hash of a site's /favicon.ico (Shodan/FOFA standard:
base64-encode the bytes, then mmh3.hash). The hash is the pivot key — feed
it to Shodan/FOFA/Censys to find every other host serving the same icon,
which often reveals related infrastructure / panel reuse.

We don't query Shodan/FOFA ourselves (paid). We give the user the hash plus
the search URLs they can click.
"""
from __future__ import annotations

import base64
import re
import urllib.parse

import mmh3

from ..utils.http import http_get
from ..utils.timing import now_iso


_FAVICON_RE = re.compile(
    r'<link[^>]+rel=["\']?(?:icon|shortcut icon|apple-touch-icon)["\']?[^>]+href=["\']([^"\']+)["\']',
    re.IGNORECASE,
)


async def hash_favicon(url: str) -> dict:
    target = (url or "").strip()
    if not target:
        return {"ok": False, "error": "Empty URL.", "target": target}
    if not target.startswith(("http://", "https://")):
        target = "https://" + target

    parsed = urllib.parse.urlparse(target)
    base = f"{parsed.scheme}://{parsed.netloc}/"

    # Try to discover favicon URL from the home page
    home = await http_get("favicon", target, timeout=10.0)
    favicon_url = None
    if home is not None and home.status_code == 200 and home.text:
        m = _FAVICON_RE.search(home.text)
        if m:
            favicon_url = urllib.parse.urljoin(base, m.group(1))
    if not favicon_url:
        favicon_url = base + "favicon.ico"

    fav = await http_get("favicon", favicon_url, timeout=10.0)
    if fav is None or fav.status_code != 200 or not fav.content:
        return {
            "ok": False, "target": target,
            "error": f"Could not fetch favicon at {favicon_url}",
            "checked_at": now_iso(),
        }

    try:
        b64 = base64.encodebytes(fav.content)
        h = mmh3.hash(b64)
    except Exception as e:
        return {"ok": False, "target": target,
                "error": f"Hash failed: {e}", "checked_at": now_iso()}

    return {
        "ok": True,
        "target": target,
        "favicon_url": favicon_url,
        "favicon_size": len(fav.content),
        "favicon_content_type": fav.headers.get("content-type"),
        "mmh3_hash": h,
        "shodan_search_url": f"https://www.shodan.io/search?query=http.favicon.hash%3A{h}",
        "fofa_search_url": f"https://en.fofa.info/result?qbase64="
                           + urllib.parse.quote(
                               base64.b64encode(f'icon_hash="{h}"'.encode()).decode()
                           ),
        "censys_search_url": f"https://search.censys.io/search?resource=hosts&q="
                             + urllib.parse.quote(f'services.http.response.favicons.md5_hash:{h}'),
        "checked_at": now_iso(),
        "note": (
            "Use this hash on Shodan / FOFA / Censys to find every other host "
            "serving the same icon — often reveals the same actor's reused infra."
        ),
    }
