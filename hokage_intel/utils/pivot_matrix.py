"""
Pivot Matrix: structured "given artifact X, do Y next" guide.

This codifies Table 3.1 from "Advanced Cyber Threat Intelligence and Hunting"
(Tiepolo & Sorensen, 2026), Chapter 3, which lists the canonical pivots an
analyst should consider when investigating a CTI artifact.

The point isn't just "run all enrichers and show output" — that's what the
enrichment grid already does. The Pivot Matrix adds the *reasoning layer*:
for each pivot, it explains WHAT analytical question the pivot answers, and
which of OUR enrichers (out of the 15 wired up) can answer it.

Example for an IP address:
  - "What domains have resolved to this IP?" (passive DNS pivot)
       → answered by VirusTotal (relations graph)
  - "What services are running on this IP?" (port/service scan pivot)
       → answered by Shodan InternetDB, Censys (not wired)
  - "Who owns this IP block?" (ASN/ownership pivot)
       → answered by IPInfo Lite, IP Detective
  - "Has this IP been reported as abusive?" (reputation pivot)
       → answered by AbuseIPDB, OTX, ThreatFox

The output is consumed by the /enrich UI which renders it as a guided
panel above the raw enrichment results.
"""
from __future__ import annotations

from typing import Any

# Each pivot is a dict with:
#   question:        the analytical question (in book's phrasing where possible)
#   target_artifact: what you'd be looking for as output
#   tools:           list of our enrichers that answer it (matches the `name`
#                    field on the enricher's catalog entry); empty list means
#                    the pivot is documented but our platform has no backend
#                    that performs it (e.g. WHOIS lookups, reverse WHOIS)
#   why:             one-sentence rationale (helps analysts understand the
#                    investigative purpose, not just the mechanic)

_PIVOTS = {
    "ip": [
        {
            "question":        "What domains have resolved to this IP?",
            "target_artifact": "Domains, hostnames",
            "tools":           ["virustotal"],
            "why":             "Passive DNS reveals other infrastructure co-hosted with the suspicious IP — often the same operator's C2 cluster.",
        },
        {
            "question":        "What services are running on this IP?",
            "target_artifact": "Open ports, software banners, fingerprints",
            "tools":           ["shodan_internetdb", "ssl_labs"],
            "why":             "Service fingerprinting can match this host to others with the same software stack (e.g. shared C2 framework).",
        },
        {
            "question":        "Who owns this IP block?",
            "target_artifact": "ASN, organization, hosting provider",
            "tools":           ["ipinfo_lite", "ip_detective"],
            "why":             "Threat actors prefer specific hosting providers; ASN patterns can link this IP to known clusters.",
        },
        {
            "question":        "Has this IP been reported as abusive?",
            "target_artifact": "Reputation reports, abuse confidence score",
            "tools":           ["abuseipdb", "alienvault_otx", "threatfox", "feodo_tracker"],
            "why":             "Community-reported abuse history establishes whether the IP is part of an active campaign.",
        },
    ],

    "domain": [
        {
            "question":        "What IPs has this domain resolved to?",
            "target_artifact": "Historical IP resolutions",
            "tools":           ["virustotal"],
            "why":             "Resolution history reveals infrastructure rotation patterns and links to related domains.",
        },
        {
            "question":        "What SSL/TLS certificates have been issued for it?",
            "target_artifact": "Certificate hashes, subject details, issuer",
            "tools":           ["crtsh", "ssl_labs"],
            "why":             "Certificate transparency logs are cryptographically verifiable; cert reuse links related domains.",
        },
        {
            "question":        "Is this domain hosting known malware?",
            "target_artifact": "Malware samples, URLhaus reports",
            "tools":           ["virustotal", "urlhaus", "alienvault_otx", "threatfox"],
            "why":             "URLhaus and ThreatFox catalogue actively-malicious domains; VT relations show file-to-domain links.",
        },
        {
            "question":        "Has this domain been scanned by URLscan?",
            "target_artifact": "Submitted scans, screenshots, requests made",
            "tools":           ["urlscan"],
            "why":             "URLscan replays the page in a sandbox — useful to see redirects, payloads, and what real users would experience.",
        },
        {
            "question":        "Has this domain been involved in a ransomware leak?",
            "target_artifact": "Leak post, victim metadata",
            "tools":           ["ransomware_live"],
            "why":             "Ransomware groups publish victim names; matching against ransomware.live catches breach confirmation.",
        },
    ],

    "url": [
        {
            "question":        "What does the page actually serve?",
            "target_artifact": "HTTP response, screenshots, payloads dropped",
            "tools":           ["urlscan", "urlhaus"],
            "why":             "Static URL inspection misses what the page does at runtime; URLscan captures the live behavior.",
        },
        {
            "question":        "Is this URL on any known malicious URL list?",
            "target_artifact": "URLhaus / OTX hits",
            "tools":           ["urlhaus", "alienvault_otx", "virustotal", "threatfox"],
            "why":             "Cross-checking against multiple URL reputation lists raises confidence before blocking.",
        },
    ],

    "md5": [
        {
            "question":        "What family is this hash?",
            "target_artifact": "Malware family classification, AV verdicts",
            "tools":           ["virustotal", "malware_bazaar", "yaraify"],
            "why":             "Family attribution lets you pivot to the family's documented TTPs and other known samples.",
        },
        {
            "question":        "What network infrastructure does it contact?",
            "target_artifact": "C2 IPs and domains observed during sandbox detonation",
            "tools":           ["virustotal", "malware_bazaar"],
            "why":             "C2 extraction from sandbox runs gives you fresh infrastructure to pivot on (passive DNS, scan, etc).",
        },
        {
            "question":        "Are there related samples by fuzzy hash?",
            "target_artifact": "SSDeep/TLSH/imphash matches — variants of this sample",
            "tools":           ["virustotal"],
            "why":             "Modern malware mutates per-build; fuzzy hashing finds related variants that exact hashing misses.",
        },
    ],

    "sha1": [
        {
            "question":        "What family is this hash?",
            "target_artifact": "Malware family classification, AV verdicts",
            "tools":           ["virustotal", "malware_bazaar"],
            "why":             "Family attribution lets you pivot to documented TTPs and related samples.",
        },
        {
            "question":        "What network infrastructure does it contact?",
            "target_artifact": "C2 IPs and domains from sandbox analysis",
            "tools":           ["virustotal", "malware_bazaar"],
            "why":             "C2 extraction gives you fresh infrastructure to pivot on.",
        },
    ],

    "sha256": [
        {
            "question":        "What family is this hash?",
            "target_artifact": "Malware family classification, AV verdicts",
            "tools":           ["virustotal", "malware_bazaar", "yaraify"],
            "why":             "Family attribution lets you pivot to the family's documented TTPs and other known samples.",
        },
        {
            "question":        "What network infrastructure does it contact?",
            "target_artifact": "C2 IPs and domains observed during sandbox detonation",
            "tools":           ["virustotal", "malware_bazaar"],
            "why":             "C2 extraction from sandbox runs gives you fresh infrastructure to pivot on.",
        },
        {
            "question":        "Are there YARA rules that match this?",
            "target_artifact": "YARA rule hits — capability fingerprints",
            "tools":           ["yaraify"],
            "why":             "YARA matches show the sample's *behaviors* (string artifacts, anti-debug, etc.) rather than just a hash.",
        },
    ],

    "cve": [
        {
            "question":        "Is this CVE on the CISA Known Exploited Vulnerabilities list?",
            "target_artifact": "Confirmed in-the-wild exploitation, due date for federal patches",
            "tools":           [],
            "why":             "KEV listing means the CVE is *actively exploited*, not just theoretical — escalate priority.",
        },
        {
            "question":        "What is the EPSS score?",
            "target_artifact": "Probability of exploitation in next 30 days (0-1)",
            "tools":           [],
            "why":             "EPSS gives a forward-looking exploitability score; useful for prioritizing among unpatched CVEs.",
        },
    ],
}

# Aliases — accept ipv4/ipv6 etc. but map to canonical 'ip'
_TYPE_ALIASES = {
    "ipv4": "ip",
    "ipv6": "ip",
    "hostname": "domain",
    "host": "domain",
    "hash_md5": "md5",
    "hash_sha1": "sha1",
    "hash_sha256": "sha256",
}


def pivots_for(ioc_type: str) -> list[dict[str, Any]]:
    """Return the pivot list for the given IOC type.

    Unknown types return an empty list rather than raising.
    """
    if not ioc_type:
        return []
    t = ioc_type.lower().strip()
    t = _TYPE_ALIASES.get(t, t)
    return _PIVOTS.get(t, [])


def all_pivot_types() -> list[str]:
    """List of IOC types we have pivot guidance for."""
    return list(_PIVOTS.keys())
