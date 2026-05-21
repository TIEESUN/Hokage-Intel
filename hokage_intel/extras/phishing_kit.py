"""
Phishing Kit Detector.

Fetch a target URL safely and fingerprint it against the phishing_signatures
table (loaded from data/seed/phishing_signatures.json on bootstrap).

Signature types:
  - "path"        — substring match against the URL path
  - "html_string" — substring match against the response body
  - "favicon_mmh3" — mmh3 hash of /favicon.ico

Returns: matched kits, severity, and supporting evidence chain.
"""
from __future__ import annotations

import base64
import re
import urllib.parse
from typing import Iterable

import mmh3

from ..db import get_db
from ..utils.http import http_get
from ..utils.timing import now_iso


_FAVICON_PATH_RE = re.compile(r'<link[^>]+rel=["\']?(?:icon|shortcut icon)["\']?[^>]+href=["\']([^"\']+)["\']', re.I)


async def detect(target_url: str) -> dict:
    """Fingerprint a URL against known phishing kit signatures."""
    # If user gave a bare domain, try HTTPS first (more common today),
    # then fall back to HTTP.
    if not target_url.startswith(("http://", "https://")):
        # Try HTTPS, fall back to HTTP if it fails.
        for scheme in ("https://", "http://"):
            attempt = scheme + target_url
            test_resp = await http_get("phishing_kit", attempt, timeout=10.0)
            if test_resp is not None and test_resp.status_code < 500:
                target_url = attempt
                resp = test_resp
                break
        else:
            return {
                "ok": False, "url": target_url,
                "error": "Could not reach target via https:// or http:// (timeout / DNS).",
                "checked_at": now_iso(),
            }
    else:
        resp = await http_get("phishing_kit", target_url, timeout=15.0)

    # Pull signatures
    conn = get_db()
    sigs = conn.execute(
        "SELECT id, kit_name, signature, sig_type FROM phishing_signatures"
    ).fetchall()

    if resp is None:
        return {
            "ok": False, "url": target_url,
            "error": "Could not reach target (timeout / DNS).",
            "checked_at": now_iso(),
        }
    if resp.status_code >= 400:
        return {
            "ok": False, "url": target_url,
            "error": f"HTTP {resp.status_code}",
            "checked_at": now_iso(),
        }

    body = resp.text or ""
    body_lower = body.lower()
    parsed = urllib.parse.urlparse(str(resp.url))
    path_lower = parsed.path.lower()

    matches: list[dict] = []
    for s in sigs:
        sig_type = s["sig_type"]
        sig = s["signature"]
        if sig_type == "path":
            if sig.lower() in path_lower:
                matches.append({
                    "sig_id": s["id"], "kit": s["kit_name"],
                    "type": sig_type, "evidence": f"URL path contains '{sig}'",
                })
        elif sig_type == "html_string":
            if sig.lower() in body_lower:
                matches.append({
                    "sig_id": s["id"], "kit": s["kit_name"],
                    "type": sig_type, "evidence": f"Page body contains '{sig[:60]}'",
                })

    # Favicon hash check
    favicon_hash = await _compute_favicon_hash(parsed, body)

    if matches:
        unique_kits = sorted({m["kit"] for m in matches if m["kit"]})
        if len(unique_kits) >= 2 or len(matches) >= 3:
            severity = "critical"
        else:
            severity = "high"
    else:
        severity = "info"

    return {
        "ok": True,
        "url": target_url,
        "final_url": str(resp.url),
        "status_code": resp.status_code,
        "matches": matches,
        "match_count": len(matches),
        "kits_seen": sorted({m["kit"] for m in matches if m["kit"]}),
        "favicon_mmh3": favicon_hash,
        "severity": severity,
        "checked_at": now_iso(),
    }


async def _compute_favicon_hash(parsed_url, body: str) -> int | None:
    """mmh3 hash of /favicon.ico for clustering."""
    favicon_url = None
    m = _FAVICON_PATH_RE.search(body or "")
    if m:
        favicon_url = urllib.parse.urljoin(
            f"{parsed_url.scheme}://{parsed_url.netloc}/", m.group(1)
        )
    else:
        favicon_url = f"{parsed_url.scheme}://{parsed_url.netloc}/favicon.ico"

    resp = await http_get("phishing_kit", favicon_url, timeout=8.0)
    if resp is None or resp.status_code != 200 or not resp.content:
        return None
    try:
        b64 = base64.encodebytes(resp.content)
        return mmh3.hash(b64)
    except Exception:
        return None
