"""
Enrichment backends.

15 tools:
  virustotal, abuseipdb, shodan_internetdb, ipinfo_lite, ip_detective,
  feodo_tracker, alienvault_otx, urlhaus, urlscan, crtsh, malware_bazaar,
  threatfox, yaraify, ransomware_live, ssl_labs

Each backend:
  - declares supported IOC types
  - declares whether it requires an API key
  - declares whether an auth tier exists at all
  - returns a structured dict with: status, data, link, source, layer
"""
from .base import EnrichmentResult, EnrichmentBackend, registry, list_backends, get_backends_for
from . import (
    virustotal,
    abuseipdb,
    shodan_internetdb,
    ipinfo_lite,
    ip_detective,
    feodo_tracker,
    alienvault_otx,
    urlhaus,
    urlscan,
    crtsh,
    malware_bazaar,
    threatfox,
    yaraify,
    ransomware_live,
    ssl_labs,
)

__all__ = ["EnrichmentResult", "EnrichmentBackend", "registry", "list_backends", "get_backends_for"]
