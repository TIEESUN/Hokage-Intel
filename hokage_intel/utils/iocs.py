"""
IOC extraction engine.

  - Refanges defanged IOCs (1[.]2[.]3[.]4 -> 1.2.3.4, hxxps -> https, [@] -> @)
  - Extracts: IPv4, IPv6, domain, URL, MD5, SHA1, SHA256, SHA512, CVE, email, ASN
  - Drops false positives (private IPs, example.com, etc.)
  - Returns surrounding context (±50 chars)

Used by the IOC Library, ingestion pipeline, and the public defang/refang tool.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Iterable

import tldextract

from ..config import IOC_FALSE_POSITIVES


# Use the bundled snapshot — no network calls at runtime.
_tld = tldextract.TLDExtract(suffix_list_urls=(), fallback_to_snapshot=True)


# --- Refanging --------------------------------------------------------

_REFANG_REPLACEMENTS = [
    (r"\[\.\]", "."),
    (r"\(\.\)", "."),
    (r"\[dot\]", "."),
    (r"\{dot\}", "."),
    (r"\[\:\]", ":"),
    (r"\[\@\]", "@"),
    (r"\[at\]", "@"),
    (r"\{at\}", "@"),
    (r"hxxp\:\/\/", "http://"),
    (r"hxxps\:\/\/", "https://"),
    (r"hxxp\[\:\]\/\/", "http://"),
    (r"hxxps\[\:\]\/\/", "https://"),
    (r"h[xX][tT][pP]s?\:\/\/", lambda m: m.group(0).replace("xxp", "ttp").replace("XXP", "TTP")),
    (r"meow\:\/\/", "http://"),
    (r"fxp\:\/\/", "ftp://"),
]


def refang(text: str) -> str:
    """Convert defanged IOCs back to actionable form."""
    if not text:
        return ""
    out = text
    for pat, repl in _REFANG_REPLACEMENTS:
        if callable(repl):
            out = re.sub(pat, repl, out)
        else:
            out = re.sub(pat, repl, out, flags=re.IGNORECASE)
    return out


# --- Defanging --------------------------------------------------------

_URL_RE_RAW = re.compile(r"\b(https?|ftp)://([^\s'\"<>]+)", re.IGNORECASE)
_DOMAIN_LIKE_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\b"
)
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d{1,2})\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d{1,2})\b")


def defang(text: str) -> str:
    """Convert IOCs to display-safe defanged form."""
    if not text:
        return ""
    out = text

    # URLs first — handle scheme + domain
    def _defang_url(m: re.Match) -> str:
        scheme = m.group(1).lower()
        rest = m.group(2)
        rest = rest.replace(".", "[.]")
        scheme = scheme.replace("http", "hxxp").replace("HTTP", "HXXP")
        return f"{scheme}[://]{rest}"

    out = _URL_RE_RAW.sub(_defang_url, out)

    # Standalone IPv4
    def _defang_ip(m: re.Match) -> str:
        return m.group(0).replace(".", "[.]")

    out = _IPV4_RE.sub(_defang_ip, out)

    # Standalone domains (only those still containing a dot — already-defanged
    # domains have [.] which won't match the domain regex)
    def _defang_domain(m: re.Match) -> str:
        d = m.group(0)
        # Skip if it looks like an IP fragment we already handled
        if d.replace(".", "").isdigit():
            return d
        return d.replace(".", "[.]")

    out = _DOMAIN_LIKE_RE.sub(_defang_domain, out)

    # Emails
    out = re.sub(r"@", "[@]", out)

    return out


# --- Extraction patterns ---------------------------------------------

_PATTERNS = {
    "ip": re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d{1,2})\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d{1,2})\b"
    ),
    "ipv6": re.compile(
        r"\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\b"
        r"|\b(?:[A-Fa-f0-9]{1,4}:){1,7}:\b"
        r"|\b(?:[A-Fa-f0-9]{1,4}:){1,6}:[A-Fa-f0-9]{1,4}\b"
    ),
    "url": re.compile(
        r"\bhttps?://[^\s\"'<>\)\]\}]+", re.IGNORECASE
    ),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "sha512": re.compile(r"\b[a-fA-F0-9]{128}\b"),
    "cve": re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE),
    "email": re.compile(
        r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"
    ),
    "asn": re.compile(r"\bAS\d{1,6}\b"),
    "domain": re.compile(
        r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\b"
    ),
}

# Order matters: extract longer hashes first to avoid double-counting
_HASH_ORDER = ("sha512", "sha256", "sha1", "md5")


def _is_private_or_special_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_link_local
        or addr.is_unspecified
    )


def _is_valid_domain(value: str) -> bool:
    """A domain is valid if tldextract finds a real TLD."""
    if value.lower() in IOC_FALSE_POSITIVES["domain"]:
        return False
    try:
        ext = _tld(value)
    except Exception:
        return False
    return bool(ext.suffix and ext.domain)


def _context_around(text: str, start: int, end: int, window: int = 50) -> str:
    s = max(0, start - window)
    e = min(len(text), end + window)
    snippet = text[s:e].replace("\n", " ").strip()
    return snippet[:300]  # hard ceiling


def extract(text: str) -> list[dict]:
    """
    Extract all IOCs from text.

    Returns list of {type, value, context} dicts, deduplicated by (type, value).
    """
    if not text or len(text) < 5:
        return []

    refanged = refang(text)
    found: dict[tuple[str, str], dict] = {}
    consumed_spans: list[tuple[int, int]] = []

    def _spans_overlap(s: int, e: int) -> bool:
        for cs, ce in consumed_spans:
            if not (e <= cs or s >= ce):
                return True
        return False

    # 1. URLs — claim spans first so domains inside URLs don't double-extract
    for m in _PATTERNS["url"].finditer(refanged):
        value = m.group(0).rstrip(".,;:!?)\"'")
        key = ("url", value.lower())
        if key in found:
            continue
        found[key] = {
            "type": "url",
            "value": value,
            "context": _context_around(refanged, m.start(), m.end()),
        }
        consumed_spans.append((m.start(), m.end()))

    # 2. Emails — also claim spans
    for m in _PATTERNS["email"].finditer(refanged):
        value = m.group(0).lower()
        if _spans_overlap(m.start(), m.end()):
            continue
        key = ("email", value)
        if key in found:
            continue
        found[key] = {
            "type": "email",
            "value": value,
            "context": _context_around(refanged, m.start(), m.end()),
        }
        consumed_spans.append((m.start(), m.end()))

    # 3. IPv4
    for m in _PATTERNS["ip"].finditer(refanged):
        value = m.group(0)
        if _is_private_or_special_ip(value):
            continue
        if value in IOC_FALSE_POSITIVES["ip"]:
            continue
        key = ("ip", value)
        if key in found:
            continue
        found[key] = {
            "type": "ip",
            "value": value,
            "context": _context_around(refanged, m.start(), m.end()),
        }

    # 4. IPv6
    for m in _PATTERNS["ipv6"].finditer(refanged):
        value = m.group(0)
        try:
            addr = ipaddress.ip_address(value)
            if addr.is_private or addr.is_loopback or addr.is_unspecified:
                continue
        except ValueError:
            continue
        key = ("ipv6", value)
        if key in found:
            continue
        found[key] = {
            "type": "ipv6",
            "value": value,
            "context": _context_around(refanged, m.start(), m.end()),
        }

    # 5. Hashes — longest first
    for hash_type in _HASH_ORDER:
        for m in _PATTERNS[hash_type].finditer(refanged):
            value = m.group(0).lower()
            # Skip if this region already eaten by a longer hash
            if _spans_overlap(m.start(), m.end()):
                continue
            key = (hash_type, value)
            if key in found:
                continue
            found[key] = {
                "type": hash_type,
                "value": value,
                "context": _context_around(refanged, m.start(), m.end()),
            }
            consumed_spans.append((m.start(), m.end()))

    # 6. CVE
    for m in _PATTERNS["cve"].finditer(refanged):
        value = m.group(0).upper()
        key = ("cve", value)
        if key in found:
            continue
        found[key] = {
            "type": "cve",
            "value": value,
            "context": _context_around(refanged, m.start(), m.end()),
        }

    # 7. ASN
    for m in _PATTERNS["asn"].finditer(refanged):
        value = m.group(0).upper()
        key = ("asn", value)
        if key in found:
            continue
        found[key] = {
            "type": "asn",
            "value": value,
            "context": _context_around(refanged, m.start(), m.end()),
        }

    # 8. Domains — last, only those NOT inside a URL/email span
    for m in _PATTERNS["domain"].finditer(refanged):
        value = m.group(0).lower().rstrip(".")
        if _spans_overlap(m.start(), m.end()):
            continue
        if not _is_valid_domain(value):
            continue
        # Skip pure-IP-looking strings
        if _PATTERNS["ip"].fullmatch(value):
            continue
        key = ("domain", value)
        if key in found:
            continue
        found[key] = {
            "type": "domain",
            "value": value,
            "context": _context_around(refanged, m.start(), m.end()),
        }

    return list(found.values())


def detect_type(value: str) -> str | None:
    """Classify a single value as one of the IOC types, or None."""
    v = value.strip()
    if not v:
        return None

    if _PATTERNS["url"].fullmatch(v):
        return "url"
    if _PATTERNS["email"].fullmatch(v):
        return "email"
    if _PATTERNS["ip"].fullmatch(v) and not _is_private_or_special_ip(v):
        return "ip"
    if _PATTERNS["ipv6"].fullmatch(v):
        return "ipv6"
    if _PATTERNS["cve"].fullmatch(v):
        return "cve"
    if _PATTERNS["asn"].fullmatch(v):
        return "asn"
    for h in _HASH_ORDER:
        if _PATTERNS[h].fullmatch(v):
            return h
    if _is_valid_domain(v):
        return "domain"
    return None


def classify_severity(text: str, default: str = "info") -> str:
    """Keyword-based severity classification."""
    from ..config import SEVERITY_KEYWORDS
    if not text:
        return default
    lower = text.lower()
    for level in ("critical", "high", "medium", "low"):
        if any(kw in lower for kw in SEVERITY_KEYWORDS.get(level, [])):
            return level
    return default
