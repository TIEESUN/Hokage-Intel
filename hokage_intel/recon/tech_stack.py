"""
Tech-stack fingerprinting.

Detects what software a website is running by matching response headers and
HTML body against a curated signature set. Equivalent to a basic Wappalyzer
scan, fully self-contained.

Signatures are conservative — only well-known, unambiguous markers. False
positives hurt more than missed detections in threat-intel work.
"""
from __future__ import annotations

import re

from ..utils.http import http_get
from ..utils.timing import now_iso


# Each entry: name, category, then matchers (header_name, regex) or (body_regex,)
_HEADER_SIGNATURES = [
    # WAFs / CDNs
    ("Cloudflare",      "cdn/waf",      "server", r"cloudflare"),
    ("Cloudflare",      "cdn/waf",      "cf-ray", r"."),
    ("Akamai",          "cdn/waf",      "server", r"AkamaiGHost"),
    ("Fastly",          "cdn/waf",      "x-served-by", r"cache-"),
    ("AWS CloudFront",  "cdn",          "via",    r"CloudFront"),
    ("Sucuri",          "waf",          "x-sucuri-id", r"."),
    ("Imperva Incapsula","waf",          "x-iinfo", r"."),
    # Web servers
    ("nginx",           "web-server",    "server", r"^nginx"),
    ("Apache",          "web-server",    "server", r"^Apache"),
    ("LiteSpeed",       "web-server",    "server", r"LiteSpeed"),
    ("Microsoft IIS",   "web-server",    "server", r"Microsoft-IIS"),
    ("Caddy",           "web-server",    "server", r"^Caddy"),
    # App stacks
    ("PHP",             "language",      "x-powered-by", r"PHP"),
    ("ASP.NET",         "framework",     "x-powered-by", r"ASP\.NET"),
    ("ASP.NET",         "framework",     "x-aspnet-version", r"."),
    ("Express.js",      "framework",     "x-powered-by", r"Express"),
    ("Next.js",         "framework",     "x-powered-by", r"Next\.js"),
    ("Vercel",          "hosting",       "server", r"Vercel"),
    ("Netlify",         "hosting",       "server", r"Netlify"),
    ("GitHub Pages",    "hosting",       "server", r"GitHub\.com"),
    # Cookie tells
    ("WordPress",       "cms",           "set-cookie", r"wordpress_"),
    ("Drupal",          "cms",           "x-drupal-cache", r"."),
    ("Joomla",          "cms",           "set-cookie", r"\bjoomla\b"),
    ("Shopify",         "ecommerce",     "x-shopify-stage", r"."),
    ("Magento",         "ecommerce",     "set-cookie", r"frontend="),
]

_BODY_SIGNATURES = [
    ("WordPress",        "cms",        r'(content="WordPress|wp-content/themes/|wp-includes/)'),
    ("Drupal",           "cms",        r'(Drupal\.settings|drupal\.js|/sites/default/files/)'),
    ("Joomla",           "cms",        r'(/templates/[\w-]+/css/|content="Joomla)'),
    ("Ghost",            "cms",        r'(<meta name="generator" content="Ghost )'),
    ("Hugo",             "ssg",        r'<meta name="generator" content="Hugo'),
    ("Jekyll",           "ssg",        r'<meta name="generator" content="Jekyll'),
    ("Gatsby",           "ssg",        r'<meta name="generator" content="Gatsby'),
    ("Next.js",          "framework",  r'(__NEXT_DATA__|/_next/static/)'),
    ("React",            "framework",  r'(react\.production\.min\.js|data-reactroot)'),
    ("Vue.js",           "framework",  r'(vue\.runtime\.|data-v-[a-f0-9]{8})'),
    ("Angular",          "framework",  r'(ng-version=|angular\.min\.js)'),
    ("Svelte",           "framework",  r'(svelte-)'),
    ("Bootstrap",        "ui-library", r'(bootstrap\.min\.css|class="[^"]*\bcontainer-fluid\b)'),
    ("Tailwind CSS",     "ui-library", r'(class="[^"]*\b(?:flex|grid|text-)[a-z0-9-]+)'),
    ("jQuery",           "js-library", r'(jquery[\.\-]?\d*\.?\d*\.?\d*\.min\.js|jQuery v\d)'),
    ("Google Analytics", "analytics",  r'(google-analytics\.com/analytics\.js|gtag\(\s*[\'"]config)'),
    ("Google Tag Manager","analytics", r'googletagmanager\.com/(?:gtm|gtag)'),
    ("Cloudflare Turnstile","anti-bot",r'(challenges\.cloudflare\.com/turnstile|cf-turnstile)'),
    ("hCaptcha",         "anti-bot",   r'(hcaptcha\.com/1/api\.js|class="h-captcha")'),
    ("reCAPTCHA",        "anti-bot",   r'(google\.com/recaptcha|class="g-recaptcha")'),
    ("Stripe",           "payments",   r'js\.stripe\.com'),
    ("PayPal",           "payments",   r'paypal\.com/sdk/js'),
    ("Klaviyo",          "marketing",  r'static\.klaviyo\.com'),
    ("HubSpot",          "marketing",  r'js\.hs(?:-scripts|-analytics)'),
    ("Intercom",         "support",    r'widget\.intercom\.io'),
]


async def fingerprint(url: str) -> dict:
    target = (url or "").strip()
    if not target:
        return {"ok": False, "error": "Empty URL.", "target": target}
    if not target.startswith(("http://", "https://")):
        target = "https://" + target

    resp = await http_get(
        "tech_fingerprint", target, timeout=15.0,
        headers={
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/120.0.0.0 Safari/537.36"
            ),
        },
    )
    if resp is None:
        return {"ok": False, "target": target,
                "error": "Network timeout.", "checked_at": now_iso()}
    if resp.status_code >= 500:
        return {"ok": False, "target": target,
                "error": f"HTTP {resp.status_code}", "checked_at": now_iso()}

    headers_norm = {k.lower(): v for k, v in resp.headers.items()}
    body = resp.text or ""

    detected: dict[str, str] = {}  # name -> category

    for name, cat, hdr, pat in _HEADER_SIGNATURES:
        val = headers_norm.get(hdr.lower(), "")
        if val and re.search(pat, val, re.IGNORECASE):
            detected[name] = cat

    for name, cat, pat in _BODY_SIGNATURES:
        try:
            if re.search(pat, body, re.IGNORECASE):
                detected[name] = cat
        except re.error:
            continue

    items = [{"name": n, "category": c} for n, c in sorted(detected.items())]

    # Group by category
    grouped: dict[str, list[str]] = {}
    for n, c in detected.items():
        grouped.setdefault(c, []).append(n)

    return {
        "ok": True,
        "target": target,
        "final_url": str(resp.url),
        "status_code": resp.status_code,
        "count": len(items),
        "items": items,
        "grouped": grouped,
        "server": headers_norm.get("server"),
        "x_powered_by": headers_norm.get("x-powered-by"),
        "checked_at": now_iso(),
    }
