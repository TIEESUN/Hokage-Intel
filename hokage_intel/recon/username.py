"""
Username recon.

Checks whether a username is registered on a curated set of sites.
Inspired by Sherlock but built without external deps — all sites are HTTP HEAD
or GET checks with response-code or response-body signatures.

Limited to ~40 high-signal sites to keep total query time under 15s.
Each site has a check method:
  - "status": registered if HTTP 200, free if 404
  - "redirect": registered if final URL contains username, free otherwise
  - "body_negative": registered if response body does NOT contain a "not found" string
  - "body_positive": registered if response body DOES contain a known marker
"""
from __future__ import annotations

import asyncio
import re

from ..utils.http import http_get
from ..utils.timing import now_iso


# Each entry: name, url_template, method, signature (depends on method)
_SITES: list[dict] = [
    {"name": "GitHub",      "url": "https://github.com/{u}",                                "method": "status"},
    {"name": "GitLab",      "url": "https://gitlab.com/{u}",                                "method": "status"},
    {"name": "Bitbucket",   "url": "https://bitbucket.org/{u}/",                            "method": "status"},
    {"name": "Reddit",      "url": "https://www.reddit.com/user/{u}/about.json",            "method": "body_negative", "sig": '"reason": "banned"'},
    {"name": "Twitter/X",   "url": "https://twitter.com/{u}",                               "method": "status"},
    {"name": "Mastodon.social", "url": "https://mastodon.social/@{u}",                      "method": "status"},
    {"name": "Instagram",   "url": "https://www.instagram.com/{u}/",                        "method": "status"},
    {"name": "TikTok",      "url": "https://www.tiktok.com/@{u}",                           "method": "body_negative", "sig": "Couldn't find this account"},
    {"name": "YouTube",     "url": "https://www.youtube.com/@{u}",                          "method": "status"},
    {"name": "Twitch",      "url": "https://www.twitch.tv/{u}",                             "method": "status"},
    {"name": "LinkedIn",    "url": "https://www.linkedin.com/in/{u}/",                      "method": "status"},
    {"name": "Facebook",    "url": "https://www.facebook.com/{u}",                          "method": "status"},
    {"name": "Pinterest",   "url": "https://www.pinterest.com/{u}/",                        "method": "status"},
    {"name": "Medium",      "url": "https://medium.com/@{u}",                               "method": "status"},
    {"name": "Dev.to",      "url": "https://dev.to/{u}",                                    "method": "status"},
    {"name": "HackerOne",   "url": "https://hackerone.com/{u}",                             "method": "status"},
    {"name": "Bugcrowd",    "url": "https://bugcrowd.com/{u}",                              "method": "status"},
    {"name": "Keybase",     "url": "https://keybase.io/{u}",                                "method": "status"},
    {"name": "Steam",       "url": "https://steamcommunity.com/id/{u}",                     "method": "body_negative", "sig": "The specified profile could not be found"},
    {"name": "Roblox",      "url": "https://www.roblox.com/user.aspx?username={u}",         "method": "status"},
    {"name": "Patreon",     "url": "https://www.patreon.com/{u}",                           "method": "status"},
    {"name": "Behance",     "url": "https://www.behance.net/{u}",                           "method": "status"},
    {"name": "Dribbble",    "url": "https://dribbble.com/{u}",                              "method": "status"},
    {"name": "Codepen",     "url": "https://codepen.io/{u}",                                "method": "status"},
    {"name": "Replit",      "url": "https://replit.com/@{u}",                               "method": "status"},
    {"name": "Stack Overflow",  "url": "https://stackoverflow.com/users/filter?filter={u}", "method": "status"},
    {"name": "Quora",       "url": "https://www.quora.com/profile/{u}",                     "method": "status"},
    {"name": "Vimeo",       "url": "https://vimeo.com/{u}",                                 "method": "status"},
    {"name": "SoundCloud",  "url": "https://soundcloud.com/{u}",                            "method": "status"},
    {"name": "About.me",    "url": "https://about.me/{u}",                                  "method": "status"},
    {"name": "Gravatar",    "url": "https://en.gravatar.com/{u}",                           "method": "status"},
    {"name": "Imgur",       "url": "https://imgur.com/user/{u}",                            "method": "status"},
    {"name": "Last.fm",     "url": "https://www.last.fm/user/{u}",                          "method": "status"},
    {"name": "Goodreads",   "url": "https://www.goodreads.com/user/show/{u}",               "method": "status"},
    {"name": "Telegram",    "url": "https://t.me/{u}",                                      "method": "body_negative", "sig": "tgme_page_title"},
    {"name": "Buy Me a Coffee", "url": "https://www.buymeacoffee.com/{u}",                  "method": "status"},
    {"name": "Ko-fi",       "url": "https://ko-fi.com/{u}",                                 "method": "status"},
    {"name": "Producthunt", "url": "https://www.producthunt.com/@{u}",                      "method": "status"},
    {"name": "AngelList",   "url": "https://wellfound.com/u/{u}",                           "method": "status"},
    {"name": "DockerHub",   "url": "https://hub.docker.com/u/{u}",                          "method": "status"},
]


_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{2,40}$")


async def _check_site(site: dict, username: str) -> dict:
    url = site["url"].format(u=username)
    method = site["method"]
    base = {
        "site": site["name"],
        "url": url,
        "status": "unknown",  # unknown | exists | not_found | error
    }
    resp = await http_get(
        "username_recon", url, timeout=8.0,
        headers={
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/120.0.0.0 Safari/537.36"
            ),
            "Accept": "text/html,*/*",
        },
    )
    if resp is None:
        base["status"] = "error"
        base["error"] = "timeout"
        return base

    if method == "status":
        if 200 <= resp.status_code < 300:
            base["status"] = "exists"
        elif resp.status_code == 404:
            base["status"] = "not_found"
        else:
            base["status"] = "unknown"
            base["http_code"] = resp.status_code
    elif method == "body_negative":
        if resp.status_code != 200:
            base["status"] = "not_found" if resp.status_code == 404 else "unknown"
        elif site.get("sig") and site["sig"] in (resp.text or ""):
            base["status"] = "not_found"
        else:
            base["status"] = "exists"
    elif method == "body_positive":
        if resp.status_code != 200:
            base["status"] = "not_found"
        elif site.get("sig") and site["sig"] in (resp.text or ""):
            base["status"] = "exists"
        else:
            base["status"] = "not_found"

    return base


async def check_username(username: str) -> dict:
    username = (username or "").strip()
    if not username or not _USERNAME_RE.match(username):
        return {
            "ok": False, "target": username,
            "error": "Username must be 2-40 chars (letters, digits, _ . -).",
        }

    sem = asyncio.Semaphore(15)

    async def _bounded(s):
        async with sem:
            try:
                return await _check_site(s, username)
            except Exception as e:
                return {"site": s["name"], "url": s["url"].format(u=username),
                        "status": "error", "error": str(e)[:120]}

    results = await asyncio.gather(*[_bounded(s) for s in _SITES])

    exists = [r for r in results if r["status"] == "exists"]
    not_found = [r for r in results if r["status"] == "not_found"]
    errors = [r for r in results if r["status"] in ("error", "unknown")]

    return {
        "ok": True,
        "target": username,
        "count": len(exists),
        "checked": len(_SITES),
        "exists": exists,
        "not_found": not_found,
        "errors": errors,
        "checked_at": now_iso(),
        "note": (
            "Big platforms (Twitter, LinkedIn, Instagram, etc.) often return 200 "
            "for both real and missing usernames due to bot protection. Treat "
            "those as inconclusive — verify manually."
        ),
    }
