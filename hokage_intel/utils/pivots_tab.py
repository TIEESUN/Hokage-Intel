"""
Pivots tab — fingerprint + related-artifact extraction from enrichment results.

Distinct from the Pivot Matrix (utils.dynamic_pivots) which suggests *what
to do next*. This module surfaces *what we already found*:

  • Certificate SHA256 fingerprints (from crt.sh)
  • Certificate Subject CNs + Issuer CNs
  • Subject Alternative Names (SANs) — strongest pivots, each is a related host
  • Related domains/IPs from URLscan submission history
  • Companion file hashes from Malware Bazaar (MD5↔SHA1↔SHA256 for same sample)
  • URLhaus URL hits
  • Cross-IOC findings from VirusTotal (passive DNS, related files)

The output is a flat list of pivot rows, one per fingerprint/artifact, formatted
to match the screenshot reference (count · type · fingerprint). Each row has:
  - kind          : 'cert_sha256' / 'cert_issuer' / 'cert_san' / 'related_domain' / etc.
  - label         : human label for the table 'Type' column ('x.509 Certificate (SHA256)')
  - fingerprint   : the actual value (hex hash, hostname, URL, etc.)
  - count         : if we have a count signal (e.g. "844 hosts share this cert" from
                    crt.sh's reverse lookup). None when we don't know — we don't
                    fake it.
  - pivot_url     : where clicking takes you
  - external_url  : alternative outbound link if no in-platform pivot exists
  - color         : UI hint
  - source        : which enricher produced this row

HONESTLY-NOTED LIMITS:
  - We DON'T have JARM or JA4 fingerprints. Producing those would require us
    to actively connect to every IP — we don't run an internet scanner.
    The Pivots tab will say so explicitly so users understand the scope.
  - "Count" values represent things we counted locally (e.g. number of certs
    crt.sh returned for this host), not "1m hosts share this fingerprint"
    type signals — that's a Censys-tier capability we don't have.
"""
from __future__ import annotations

import logging
from typing import Any
from urllib.parse import quote

log = logging.getLogger(__name__)


def _pivot(*, kind: str, label: str, fingerprint: str,
           count: int | None = None,
           pivot_url: str | None = None,
           external_url: str | None = None,
           color: str = "violet",
           source: str = "") -> dict[str, Any]:
    return {
        "kind":         kind,
        "label":        label,
        "fingerprint":  fingerprint,
        "count":        count,
        "pivot_url":    pivot_url,
        "external_url": external_url,
        "color":        color,
        "source":       source,
    }


def generate_pivots_tab(ioc_type: str, value: str, results: list[dict]) -> dict:
    """Build the Pivots tab data for an enriched IOC.

    Returns:
        {
          'pivots':     [pivot_row, ...],
          'group_counts': {'cert': N, 'related_host': N, ...},
          'limitations': ['We don\'t compute JARM/JA4 ...'],
        }
    """
    pivots: list[dict] = []

    for r in results:
        if r.get("status") != "ok":
            continue
        tool = r.get("tool", "")
        data = r.get("data") or {}

        # ==================================================
        # crt.sh — certificates + SANs + issuers
        # ==================================================
        if tool == "crt.sh":
            certs        = data.get("certs") or []
            unique_sans  = data.get("unique_sans") or []
            unique_issuers = data.get("unique_issuers") or []

            # One row per UNIQUE issuer (often just 1-3)
            for issuer in unique_issuers[:5]:
                pivots.append(_pivot(
                    kind="cert_issuer",
                    label="Certificate Issuer CN",
                    fingerprint=str(issuer),
                    count=None,    # crt.sh doesn't tell us "how many hosts use this CA"
                    pivot_url=None,
                    external_url=f"https://crt.sh/?Identity={quote(str(issuer))}",
                    color="lime",
                    source="crt.sh",
                ))

            # One row per unique cert serial — but cap to avoid wall of certs
            for c in certs[:15]:
                serial = c.get("serial") or ""
                common = c.get("common_name") or ""
                if common:
                    pivots.append(_pivot(
                        kind="cert_subject_cn",
                        label="Certificate Subject CN",
                        fingerprint=str(common),
                        count=None,
                        pivot_url=f"/enrich?type=domain&value={quote(str(common))}",
                        external_url=None,
                        color="cyan",
                        source="crt.sh",
                    ))
                if serial:
                    pivots.append(_pivot(
                        kind="cert_serial",
                        label="Certificate Serial",
                        fingerprint=str(serial),
                        count=None,
                        pivot_url=None,
                        external_url=f"https://crt.sh/?serial={quote(str(serial))}",
                        color="violet",
                        source="crt.sh",
                    ))

            # SANs — the strongest pivot (each SAN = a related hostname)
            for san in unique_sans[:30]:
                pivots.append(_pivot(
                    kind="cert_san",
                    label="Subject Alt Name (SAN)",
                    fingerprint=str(san),
                    count=None,
                    pivot_url=f"/enrich?type=domain&value={quote(str(san))}",
                    external_url=f"https://crt.sh/?q={quote(str(san))}",
                    color="amber",
                    source="crt.sh",
                ))

        # ==================================================
        # URLscan — submission history with related artifacts
        # ==================================================
        if tool == "URLscan":
            urlscan_results = data.get("results") or []
            seen_domains: set[str] = set()
            seen_ips: set[str] = set()
            for s in urlscan_results:
                dom = s.get("domain")
                if dom and dom != value and dom not in seen_domains:
                    seen_domains.add(dom)
                    pivots.append(_pivot(
                        kind="related_host",
                        label="Related Host",
                        fingerprint=str(dom),
                        count=None,
                        pivot_url=f"/enrich?type=domain&value={quote(str(dom))}",
                        external_url=s.get("result"),
                        color="cyan",
                        source="URLscan",
                    ))
                ip = s.get("ip")
                if ip and ip != value and ip not in seen_ips:
                    seen_ips.add(ip)
                    pivots.append(_pivot(
                        kind="related_ip",
                        label="Related IP",
                        fingerprint=str(ip),
                        count=None,
                        pivot_url=f"/enrich?type=ip&value={quote(str(ip))}",
                        external_url=s.get("result"),
                        color="cyan",
                        source="URLscan",
                    ))

        # ==================================================
        # Malware Bazaar — companion hashes for the same sample
        # ==================================================
        if tool == "Malware Bazaar":
            # If user enriched by SHA256, the MD5 and SHA1 are pivots to the same file
            for hash_field, label, hash_kind in (
                ("md5",    "MD5 (same sample)",    "md5"),
                ("sha1",   "SHA1 (same sample)",   "sha1"),
                ("sha256", "SHA256 (same sample)", "sha256"),
            ):
                h = data.get(hash_field)
                if h and h != value:
                    pivots.append(_pivot(
                        kind=f"hash_{hash_kind}",
                        label=label,
                        fingerprint=str(h),
                        count=None,
                        pivot_url=f"/enrich?type={hash_kind}&value={quote(str(h))}",
                        external_url=f"https://bazaar.abuse.ch/sample/{quote(str(h))}/",
                        color="amber",
                        source="Malware Bazaar",
                    ))
            # Family signature
            sig = data.get("signature")
            if sig:
                pivots.append(_pivot(
                    kind="malware_family",
                    label="Malware Family",
                    fingerprint=str(sig),
                    count=None,
                    pivot_url=None,
                    external_url=f"https://bazaar.abuse.ch/browse.php?search=signature%3A{quote(str(sig))}",
                    color="magenta",
                    source="Malware Bazaar",
                ))
            # Tags
            for tag in (data.get("tags") or [])[:6]:
                pivots.append(_pivot(
                    kind="malware_tag",
                    label="Sample Tag",
                    fingerprint=str(tag),
                    count=None,
                    pivot_url=None,
                    external_url=f"https://bazaar.abuse.ch/browse/tag/{quote(str(tag))}/",
                    color="amber",
                    source="Malware Bazaar",
                ))

        # ==================================================
        # URLhaus — URL/payload references
        # ==================================================
        if tool == "URLhaus":
            # URLhaus single-result payloads vary; just emit a link
            urlhaus_id = data.get("urlhaus_reference") or data.get("reference")
            if urlhaus_id:
                pivots.append(_pivot(
                    kind="urlhaus_entry",
                    label="URLhaus Entry",
                    fingerprint=str(urlhaus_id),
                    count=None,
                    pivot_url=None,
                    external_url=str(urlhaus_id) if urlhaus_id.startswith("http") else f"https://urlhaus.abuse.ch/url/{quote(str(urlhaus_id))}/",
                    color="amber",
                    source="URLhaus",
                ))
            # Threat tag
            tags = data.get("tags") or []
            if isinstance(tags, list):
                for tag in tags[:5]:
                    pivots.append(_pivot(
                        kind="urlhaus_tag",
                        label="URLhaus Tag",
                        fingerprint=str(tag),
                        count=None,
                        pivot_url=None,
                        external_url=f"https://urlhaus.abuse.ch/browse/tag/{quote(str(tag))}/",
                        color="amber",
                        source="URLhaus",
                    ))

        # ==================================================
        # VirusTotal — pull ASN as a cluster pivot
        # (full VT relations data would need a separate VT call; we
        # surface what comes back in the basic enrichment.)
        # ==================================================
        if tool == "VirusTotal":
            asn = data.get("asn")
            org = data.get("as_owner")
            if asn:
                label_text = f"AS{asn}" + (f" ({org})" if org else "")
                pivots.append(_pivot(
                    kind="asn",
                    label="ASN / Hosting",
                    fingerprint=label_text,
                    count=None,
                    pivot_url=None,
                    external_url=f"https://search.censys.io/search?resource=hosts&q={quote(f'AS{asn}')}",
                    color="lime",
                    source="VirusTotal",
                ))

    # Dedupe — same (kind, fingerprint) shouldn't appear twice even if
    # multiple sources reported it
    seen: set[tuple] = set()
    unique_pivots: list[dict] = []
    for p in pivots:
        key = (p["kind"], p["fingerprint"])
        if key in seen:
            continue
        seen.add(key)
        unique_pivots.append(p)

    # Group counts for the UI summary header
    group_counts: dict[str, int] = {}
    for p in unique_pivots:
        # Roll subtypes under coarse groups
        if p["kind"].startswith("cert_"):
            group_counts["certificate"] = group_counts.get("certificate", 0) + 1
        elif p["kind"].startswith("related_"):
            group_counts["related host/ip"] = group_counts.get("related host/ip", 0) + 1
        elif p["kind"].startswith("hash_"):
            group_counts["companion hash"] = group_counts.get("companion hash", 0) + 1
        elif p["kind"] in ("malware_family", "malware_tag"):
            group_counts["malware metadata"] = group_counts.get("malware metadata", 0) + 1
        elif p["kind"].startswith("urlhaus_"):
            group_counts["urlhaus"] = group_counts.get("urlhaus", 0) + 1
        elif p["kind"] == "asn":
            group_counts["hosting"] = group_counts.get("hosting", 0) + 1
        else:
            group_counts["other"] = group_counts.get("other", 0) + 1

    return {
        "pivots":       unique_pivots,
        "group_counts": group_counts,
        "limitations": [
            "JARM and JA4 TLS fingerprints aren't available — they require an active internet scanner.",
            "\"Hosts sharing this fingerprint\" counts (Censys/Shodan-tier data) aren't available without paid feeds.",
            "Pivots come from what each enabled enricher returned — add API keys on /settings to unlock more.",
        ],
    }
