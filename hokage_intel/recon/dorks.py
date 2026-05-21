"""
Google dorks builder.

Composes a curated set of investigative search queries for a given target
domain, returning ready-to-click Google + Bing + DuckDuckGo URLs. Saves the
analyst from typing dozens of `site:` operators by hand.

No network calls — pure URL construction.
"""
from __future__ import annotations

import urllib.parse

from ..utils.timing import now_iso


# Each entry: label, category, query template (with {target} placeholder)
_DORKS: list[dict] = [
    # Surface
    {"label": "All indexed pages",        "category": "surface",
     "template": "site:{target}"},
    {"label": "Subdomain hunt",           "category": "surface",
     "template": "site:*.{target} -site:www.{target}"},
    {"label": "Login pages",              "category": "surface",
     "template": 'site:{target} (inurl:login OR inurl:signin OR intitle:login)'},
    {"label": "Admin panels",             "category": "surface",
     "template": 'site:{target} (inurl:admin OR inurl:dashboard OR intitle:admin)'},

    # Sensitive content
    {"label": "Exposed config files",     "category": "sensitive",
     "template": 'site:{target} (filetype:env OR filetype:yaml OR filetype:ini OR filetype:cfg)'},
    {"label": "Backup files",             "category": "sensitive",
     "template": 'site:{target} (ext:bak OR ext:backup OR ext:old OR ext:swp)'},
    {"label": "Database dumps",           "category": "sensitive",
     "template": 'site:{target} (ext:sql OR ext:dump OR ext:db)'},
    {"label": "Open directories",         "category": "sensitive",
     "template": 'site:{target} intitle:"index of"'},
    {"label": "Logs files",               "category": "sensitive",
     "template": 'site:{target} (ext:log OR inurl:/log/ OR inurl:debug.log)'},
    {"label": "Documents (PDF/DOC/XLS)",  "category": "sensitive",
     "template": 'site:{target} (filetype:pdf OR filetype:doc OR filetype:xls OR filetype:docx)'},

    # Credentials / secrets
    {"label": "Password files",           "category": "secrets",
     "template": 'site:{target} (intext:"password" OR intext:"passwd" OR intext:"BEGIN RSA PRIVATE KEY")'},
    {"label": "API keys / tokens",        "category": "secrets",
     "template": 'site:{target} (intext:"api_key" OR intext:"apikey" OR intext:"AKIA")'},
    {"label": "Stack traces",             "category": "secrets",
     "template": 'site:{target} (intext:"Traceback (most recent call last)" OR intext:"Fatal error" OR intext:"Warning:")'},

    # Branding / leaks
    {"label": "Pastebin leaks",           "category": "leaks",
     "template": '("{target}" OR "@{target}") (site:pastebin.com OR site:ghostbin.com OR site:rentry.co)'},
    {"label": "GitHub leaks",             "category": "leaks",
     "template": '"{target}" (site:github.com OR site:gitlab.com OR site:bitbucket.org)'},
    {"label": "Forum mentions",           "category": "leaks",
     "template": '"{target}" (site:reddit.com OR site:stackoverflow.com OR site:quora.com)'},
    {"label": "Breach mentions",          "category": "leaks",
     "template": '"{target}" (breach OR leaked OR dump OR exposed)'},

    # People
    {"label": "LinkedIn employees",       "category": "people",
     "template": 'site:linkedin.com/in/ "{target}"'},
    {"label": "Email patterns",           "category": "people",
     "template": '"@{target}"'},
]


def build(target: str) -> dict:
    target = (target or "").strip().lower().lstrip("*.")
    if not target:
        return {"ok": False, "error": "Empty target.", "target": target}

    items = []
    for d in _DORKS:
        q = d["template"].format(target=target)
        items.append({
            "label": d["label"],
            "category": d["category"],
            "query": q,
            "google_url": "https://www.google.com/search?q=" + urllib.parse.quote(q),
            "bing_url":   "https://www.bing.com/search?q="   + urllib.parse.quote(q),
            "duckduckgo_url": "https://duckduckgo.com/?q="   + urllib.parse.quote(q),
        })

    return {
        "ok": True,
        "target": target,
        "count": len(items),
        "items": items,
        "checked_at": now_iso(),
        "note": (
            "Dorks are query templates; click any engine button to run. "
            "Some queries may require captcha solves on Google."
        ),
    }
