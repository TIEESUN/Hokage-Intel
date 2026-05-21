"""Runtime configuration. No secrets here — keys live in the DB."""
from __future__ import annotations

import os
from pathlib import Path


# --- Paths ----------------------------------------------------------

ROOT_DIR = Path(__file__).resolve().parent.parent
PACKAGE_DIR = Path(__file__).resolve().parent
DATA_DIR = ROOT_DIR / "data"
SEED_DIR = DATA_DIR / "seed"
CACHE_DIR = DATA_DIR / "cache"
STATIC_DIR = ROOT_DIR / "static"
TEMPLATES_DIR = ROOT_DIR / "templates"

DB_PATH = DATA_DIR / "platform.db"

DATA_DIR.mkdir(exist_ok=True, parents=True)
CACHE_DIR.mkdir(exist_ok=True, parents=True)


# --- Server ---------------------------------------------------------

HOST = os.environ.get("HOKAGE_HOST", "127.0.0.1")
PORT = int(os.environ.get("HOKAGE_PORT", "8080"))


# --- HTTP client ----------------------------------------------------

USER_AGENT = "Hokage-Intel/0.3.0 (+local)"
DEFAULT_TIMEOUT = 15.0
LONG_TIMEOUT = 45.0


# --- Caching --------------------------------------------------------

# Default TTLs per tool (seconds). Tools can override.
DEFAULT_CACHE_TTL = {
    "virustotal": 21_600,        # 6h
    "abuseipdb": 21_600,         # 6h
    "shodan_internetdb": 86_400, # 24h
    "ipinfo_lite": 86_400,
    "ip_detective": 21_600,
    "feodo_tracker": 3_600,      # 1h — refreshed often
    "alienvault_otx": 21_600,
    "urlhaus": 3_600,
    "urlscan": 21_600,
    "crtsh": 86_400,
    "malware_bazaar": 86_400,
    "threatfox": 3_600,
    "yaraify": 86_400,
    "ransomware_live": 1_800,    # 30min
    "ssl_labs": 86_400,
    "wayback": 86_400,
    "rdap": 86_400,
    "github_search": 1_800,
}


# --- Rate limits (req/min, conservative) ----------------------------

RATE_LIMITS = {
    "virustotal": 4,             # free-tier hard limit
    "abuseipdb": 60,
    "shodan_internetdb": 10,     # polite (no docs limit)
    "ipinfo_lite": 100,
    "ip_detective": 60,
    "feodo_tracker": 10,
    "alienvault_otx": 30,
    "urlhaus": 10,
    "urlscan": 30,
    "crtsh": 10,
    "malware_bazaar": 10,
    "threatfox": 10,
    "yaraify": 10,
    "ransomware_live": 10,
    "ssl_labs": 5,
    "wayback": 30,
    "rdap": 30,
    "github_search": 10,
    "phishstats": 10,
}


# --- Tool registry --------------------------------------------------

# Whether this tool *requires* an API key for any function.
# True  = won't run without a key
# False = works keyless; key is optional (better quotas / authenticated rate)
TOOL_REQUIRES_KEY = {
    "virustotal": True,
    "abuseipdb": True,
    "shodan_internetdb": False,
    "ipinfo_lite": True,
    "ip_detective": True,
    "feodo_tracker": False,
    "alienvault_otx": True,
    # abuse.ch family — all 4 now require an Auth-Key (since 2024 consolidation).
    # They all share ONE key called "abusech" (per-tool keys also work for back-compat).
    "urlhaus": True,
    "urlscan": True,
    "crtsh": False,
    "malware_bazaar": True,
    "threatfox": True,
    "yaraify": True,
    "ransomware_live": False,
    "ssl_labs": False,
    "github_search": False,
    "hibp": True,
    "phishstats": False,
}

# Whether the provider has *any* authenticated tier (so the "add key" UI is meaningful).
TOOL_HAS_AUTH_TIER = {
    "virustotal": True,
    "abuseipdb": True,
    "shodan_internetdb": False,   # no auth tier exists
    "ipinfo_lite": True,
    "ip_detective": True,
    "feodo_tracker": False,
    "alienvault_otx": True,
    "urlhaus": True,              # auth-key boost is real
    "urlscan": True,
    "crtsh": False,               # public DB, no key
    "malware_bazaar": True,       # auth-key for Pro / higher quota
    "threatfox": True,            # auth-key for Pro / higher quota
    "yaraify": True,
    "ransomware_live": True,      # has Pro key (we still don't use Pro endpoints, but key works)
    "ssl_labs": False,            # no auth tier
    "github_search": True,        # PAT raises rate limit
    "hibp": True,
    "phishstats": False,
}


# --- Severity keyword classification --------------------------------

SEVERITY_KEYWORDS = {
    "critical": [
        "0day", "zero-day", "zero day", "actively exploited", "in the wild",
        "kev added", "wormable", "rce", "remote code execution",
        "ransomware deploy", "mass exploit", "cisa kev",
    ],
    "high": [
        "exploit", "poc", "proof of concept", "vulnerability", "cve-",
        "backdoor", "stealer", "rat ", "ransomware", "phishing campaign",
        "apt", "data breach", "leak", "credential",
    ],
    "medium": [
        "scam", "malicious", "suspicious", "advisory", "warning",
        "patch", "fix", "update available",
    ],
    "low": ["report", "research", "analysis", "blog", "writeup"],
}


# --- Misc -----------------------------------------------------------

# IOC false-positive blocklists (RFC1918, examples, etc.)
IOC_FALSE_POSITIVES = {
    "ip": {
        "0.0.0.0", "127.0.0.1", "255.255.255.255",
        "1.1.1.1", "8.8.8.8", "8.8.4.4", "9.9.9.9",
    },
    "domain": {
        "example.com", "example.org", "example.net",
        "localhost", "test.com", "domain.com",
        "google.com", "github.com", "microsoft.com",
        "twitter.com", "facebook.com", "youtube.com",
        "schema.org", "w3.org",
    },
}
