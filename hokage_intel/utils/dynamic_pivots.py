"""
Per-IOC dynamic pivot generator — Chapter 3's pivot matrix made operational.

Instead of a static "given IP, do Y next" lookup, this module *inspects the
actual enrichment results we just got back* and produces personalized next
steps. The output is fundamentally different for the same IOC type depending
on what each backend returned:

  - Did VirusTotal flag it malicious? Add a high-priority "investigate the
    malicious verdicts" pivot.
  - Did AbuseIPDB return an abuse_confidence > 50? Add a "review reports"
    pivot pointing at AbuseIPDB's report list URL.
  - Did the ASN come back as a known bulletproof hoster? Promote it as a
    high-confidence finding.
  - Has this IOC already been ingested into our local DB (linked to actors,
    campaigns, or seen in feeds)? Surface that as a "local context" pivot.
  - Has it appeared in a known ransomware leak? Surface the leak.

Each pivot is one of three types:
  - artifact:   click to launch a fresh /enrich on a discovered artifact
                (e.g. an ASN, a related domain, a hash extracted from the data)
  - external:   open an external URL (e.g. VT report, AbuseIPDB reports page)
  - internal:   navigate to another platform page (e.g. /actors/X, /campaigns/Y)

The UI renders each pivot as a clickable action button rather than a
description.
"""
from __future__ import annotations

import logging
from typing import Any
from urllib.parse import quote

from ..db import get_db

log = logging.getLogger(__name__)


# ----------------------------------------------------------------------
# Local-DB lookups — what do we already know about this IOC?
# ----------------------------------------------------------------------

def _local_context(ioc_type: str, value: str) -> dict[str, Any]:
    """Pull facts about this IOC from our own DB. Used to surface context
    the user might not realize is already there."""
    conn = get_db()
    out: dict[str, Any] = {
        "in_iocs":         False,
        "first_seen":      None,
        "last_seen":       None,
        "feed_count":      0,
        "linked_actors":   [],
        "linked_families": [],
        "campaigns":       [],
    }

    # Normalize type for our internal storage
    type_map = {
        "ip": "ipv4", "ipv4": "ipv4", "domain": "domain", "url": "url",
        "md5": "md5", "sha1": "sha1", "sha256": "sha256",
    }
    db_type = type_map.get(ioc_type.lower(), ioc_type.lower())

    ioc_row = conn.execute(
        "SELECT id, first_seen, last_seen FROM iocs WHERE type = ? AND value = ?",
        (db_type, value),
    ).fetchone()
    if ioc_row:
        out["in_iocs"] = True
        out["first_seen"] = ioc_row["first_seen"]
        out["last_seen"]  = ioc_row["last_seen"]

    # actor_iocs.ioc_type stores 'ipv4' / 'domain' / etc.
    actor_rows = conn.execute(
        """
        SELECT DISTINCT a.id, a.name
          FROM actor_iocs ai
          JOIN threat_actors a ON a.id = ai.actor_id
         WHERE ai.ioc_type = ? AND ai.ioc_value = ?
         LIMIT 10
        """,
        (db_type, value),
    ).fetchall()
    out["linked_actors"] = [{"id": r["id"], "name": r["name"]} for r in actor_rows]

    # stealer_iocs.indicator_type uses 'ip'/'domain'/'url'/'hash_md5'/'hash_sha256'
    stealer_type_map = {
        "ipv4": "ip", "ip": "ip", "domain": "domain", "url": "url",
        "md5": "hash_md5", "sha256": "hash_sha256",
    }
    stealer_type = stealer_type_map.get(db_type)
    if stealer_type:
        fam_rows = conn.execute(
            """
            SELECT DISTINCT mf.id, mf.common_name
              FROM stealer_iocs si
              JOIN malware_families mf ON mf.id = si.family_id
             WHERE si.indicator_type = ? AND si.indicator = ?
             LIMIT 10
            """,
            (stealer_type, value),
        ).fetchall()
        out["linked_families"] = [
            {"id": r["id"], "name": r["common_name"]} for r in fam_rows
        ]

    # Campaigns table — link via campaign_iocs join table if exists
    try:
        camp_rows = conn.execute(
            """
            SELECT DISTINCT c.id, c.name
              FROM campaign_iocs ci
              JOIN campaigns c ON c.id = ci.campaign_id
              JOIN iocs i ON i.id = ci.ioc_id
             WHERE i.type = ? AND i.value = ?
             LIMIT 5
            """,
            (db_type, value),
        ).fetchall()
        out["campaigns"] = [{"id": r["id"], "name": r["name"]} for r in camp_rows]
    except Exception:
        pass  # campaign_iocs / campaigns tables may not exist yet

    # Feed item count — how many times mentioned in our feeds?
    feed_count = conn.execute(
        """
        SELECT COUNT(DISTINCT source_feed_id) FROM iocs
         WHERE type = ? AND value = ? AND source_feed_id IS NOT NULL
        """,
        (db_type, value),
    ).fetchone()
    out["feed_count"] = (feed_count[0] or 0) if feed_count else 0

    return out


# ----------------------------------------------------------------------
# Result inspectors — pull useful artifacts from per-backend data
# ----------------------------------------------------------------------

def _findings_from_results(results: list[dict]) -> dict[str, Any]:
    """Extract structured signals from the list of enrichment results.
    Returns a single flat dict of findings the pivot generators can
    inspect.
    """
    f: dict[str, Any] = {
        # Reputation signals
        "vt_malicious":    0,       # VT malicious vendor count
        "vt_suspicious":   0,
        "abuse_score":     None,    # 0-100 from AbuseIPDB
        "feodo_tracker":   False,   # IP on Feodo (banking trojan C2) tracker?
        "urlhaus_hit":     False,
        "threatfox_hit":   False,
        "ransom_leak":     None,    # ransomware.live group name if matched
        # Network signals
        "asn":             None,
        "asn_org":         None,
        "country":         None,
        "open_ports":      [],
        # Pivot artifacts
        "external_links":  [],      # [(label, url)] — VT report, AbuseIPDB report list, etc.
        # Status flags
        "vt_clean":        False,   # explicitly came back with 0 vendors flagging
    }

    for r in results:
        if r.get("status") != "ok":
            continue
        tool = r.get("tool", "")
        data = r.get("data") or {}

        # VirusTotal: malicious/suspicious vendor counts
        if tool == "VirusTotal":
            mal = data.get("malicious") or 0
            sus = data.get("suspicious") or 0
            f["vt_malicious"] += mal
            f["vt_suspicious"] += sus
            if mal == 0 and sus == 0:
                f["vt_clean"] = True
            f["asn"]      = f["asn"]      or data.get("asn")
            f["asn_org"]  = f["asn_org"]  or data.get("as_owner")
            f["country"]  = f["country"]  or data.get("country")
            if r.get("external_link"):
                f["external_links"].append(("VirusTotal report", r["external_link"]))

        # AbuseIPDB
        if tool == "AbuseIPDB":
            score = data.get("abuse_confidence")
            if score is not None:
                f["abuse_score"] = score
            f["asn"]      = f["asn"]     or data.get("asn")
            f["country"]  = f["country"] or data.get("country")
            if r.get("external_link"):
                f["external_links"].append(("AbuseIPDB reports", r["external_link"]))

        # Feodo Tracker
        if tool == "Feodo Tracker":
            # Feodo only returns a result if there IS a hit
            f["feodo_tracker"] = True
            if r.get("external_link"):
                f["external_links"].append(("Feodo Tracker entry", r["external_link"]))

        # IPinfo / IP Detective fallbacks for ASN/country
        if tool in ("IPinfo Lite", "IP Detective"):
            f["asn"]     = f["asn"]     or data.get("asn") or data.get("asn_number")
            f["asn_org"] = f["asn_org"] or data.get("org") or data.get("asn_org")
            f["country"] = f["country"] or data.get("country")

        # Shodan InternetDB — exposes open ports for IPs
        if tool == "Shodan InternetDB":
            ports = data.get("ports") or data.get("open_ports") or []
            if isinstance(ports, list):
                f["open_ports"].extend(p for p in ports if p not in f["open_ports"])

        # URLhaus
        if tool == "URLhaus":
            f["urlhaus_hit"] = True
            if r.get("external_link"):
                f["external_links"].append(("URLhaus entry", r["external_link"]))

        # ThreatFox
        if tool == "ThreatFox":
            f["threatfox_hit"] = True
            if r.get("external_link"):
                f["external_links"].append(("ThreatFox entry", r["external_link"]))

        # Ransomware.live
        if tool == "Ransomware.live":
            # data may contain a 'group' field for the gang that listed the victim
            group = data.get("group") or data.get("group_name")
            if group:
                f["ransom_leak"] = group

    return f


# ----------------------------------------------------------------------
# Pivot builders
# ----------------------------------------------------------------------

def _make_pivot(
    *, kind: str, label: str, why: str, severity: str = "info",
    action_url: str | None = None, internal_target: str | None = None,
    external_url: str | None = None,
) -> dict:
    """Construct one pivot dict for the UI."""
    return {
        "kind":            kind,             # 'artifact' | 'external' | 'internal' | 'note'
        "label":           label,
        "why":             why,
        "severity":        severity,         # 'critical' | 'high' | 'medium' | 'info' | 'good'
        "action_url":      action_url,       # for kind='artifact' (relative /enrich URL)
        "internal_target": internal_target,  # for kind='internal' (page path)
        "external_url":    external_url,     # for kind='external' (external URL)
    }


def generate_pivots(
    ioc_type: str,
    value: str,
    results: list[dict],
) -> list[dict]:
    """Top-level dispatcher: builds the personalized pivot list for an IOC
    given the enrichment results we just gathered.

    Returns a list of pivot dicts ordered by severity (critical first).
    """
    findings = _findings_from_results(results)
    local    = _local_context(ioc_type, value)
    pivots: list[dict] = []

    # ============================================================
    # 1. CRITICAL: Active malicious confirmations
    # ============================================================
    if findings["vt_malicious"] >= 5:
        pivots.append(_make_pivot(
            kind="external",
            severity="critical",
            label=f"Confirmed malicious — {findings['vt_malicious']} VT vendors flagging",
            why=(
                "Five or more vendors agreeing is high-confidence. Review the full "
                "report to see which vendors flagged it and what malware family they "
                "attribute it to — that name unlocks further pivots."
            ),
            external_url=next(
                (u for l, u in findings["external_links"] if "VirusTotal" in l), None,
            ),
        ))
    elif findings["vt_malicious"] >= 1:
        pivots.append(_make_pivot(
            kind="external",
            severity="high",
            label=f"Partial malicious — {findings['vt_malicious']} VT vendor(s) flagging",
            why=(
                "Some vendors flagged this but most haven't yet. Either it's a new "
                "campaign with limited coverage, a false positive, or a targeted "
                "tool that hasn't been broadly studied. Cross-check the vendor names."
            ),
            external_url=next(
                (u for l, u in findings["external_links"] if "VirusTotal" in l), None,
            ),
        ))

    if findings["abuse_score"] is not None and findings["abuse_score"] >= 75:
        pivots.append(_make_pivot(
            kind="external",
            severity="high",
            label=f"AbuseIPDB confidence {findings['abuse_score']}%",
            why=(
                "AbuseIPDB confidence above 75% means multiple recent abuse reports. "
                "Review the report list to see what kind of abuse (SSH brute force, "
                "scanning, exploit attempts, mail spam) so you know what to block."
            ),
            external_url=next(
                (u for l, u in findings["external_links"] if "AbuseIPDB" in l), None,
            ),
        ))

    if findings["feodo_tracker"]:
        pivots.append(_make_pivot(
            kind="external",
            severity="critical",
            label="Listed on Feodo Tracker — known banking trojan C2",
            why=(
                "Feodo only lists IPs confirmed as active C2 for Emotet, Heodo, "
                "Dridex, TrickBot, or QakBot. This is a hard malicious verdict. "
                "Block immediately and look for outbound connections to it in "
                "your logs."
            ),
            external_url=next(
                (u for l, u in findings["external_links"] if "Feodo" in l), None,
            ),
        ))

    if findings["urlhaus_hit"]:
        pivots.append(_make_pivot(
            kind="external",
            severity="high",
            label="Listed on URLhaus — known malicious URL/domain",
            why="abuse.ch URLhaus only catalogues confirmed malware delivery URLs. Pivot to see the malware family and download history.",
            external_url=next(
                (u for l, u in findings["external_links"] if "URLhaus" in l), None,
            ),
        ))

    if findings["threatfox_hit"]:
        pivots.append(_make_pivot(
            kind="external",
            severity="high",
            label="Indexed in ThreatFox",
            why="ThreatFox provides the malware family and confidence score for this IOC. Use the entry to pivot to other indicators in the same campaign.",
            external_url=next(
                (u for l, u in findings["external_links"] if "ThreatFox" in l), None,
            ),
        ))

    if findings["ransom_leak"]:
        pivots.append(_make_pivot(
            kind="external",
            severity="critical",
            label=f"Listed as ransomware victim — group: {findings['ransom_leak']}",
            why=f"This domain appears on {findings['ransom_leak']}'s leak site. The organization was breached; look for IOCs associated with that ransomware group's TTPs.",
            internal_target=f"/actors?q={quote(findings['ransom_leak'])}",
        ))

    # ============================================================
    # 2. LOCAL CONTEXT: What does our own DB already know?
    # ============================================================
    for actor in local["linked_actors"]:
        pivots.append(_make_pivot(
            kind="internal",
            severity="high",
            label=f"Already attributed to {actor['name']}",
            why=f"This IOC is in our actor_iocs table linked to {actor['name']}. Open the actor page for context — known TTPs, related infrastructure, target sectors.",
            internal_target=f"/actors/{actor['id']}",
        ))

    for fam in local["linked_families"]:
        pivots.append(_make_pivot(
            kind="internal",
            severity="high",
            label=f"Known indicator for {fam['name']}",
            why=f"This IOC is in our stealer_iocs table for the {fam['name']} family. Open the family page to see related infrastructure.",
            internal_target=f"/stealers/{fam['id']}",
        ))

    for c in local["campaigns"]:
        pivots.append(_make_pivot(
            kind="internal",
            severity="medium",
            label=f"Tracked in campaign: {c['name']}",
            why="Already in an active campaign on this platform. Open the campaign for full context.",
            internal_target=f"/campaigns/{c['id']}",
        ))

    if local["in_iocs"] and not local["linked_actors"] and not local["linked_families"]:
        pivots.append(_make_pivot(
            kind="note",
            severity="info",
            label=f"Seen in {local['feed_count']} platform feed item(s)" if local['feed_count'] else "Stored in IOC library",
            why=f"This IOC was first seen on {local['first_seen']} and last seen on {local['last_seen']}. Look at the source feed items for context, or tag it to a campaign.",
            internal_target=f"/iocs?q={quote(value)}",
        ))

    # ============================================================
    # 3. ARTIFACT PIVOTS: New things to investigate
    # ============================================================
    if findings["asn"]:
        # ASN is a strong pivot — same actor often reuses the same hoster
        asn_label = f"AS{findings['asn']}" if not str(findings['asn']).startswith("AS") else findings['asn']
        org = f" ({findings['asn_org']})" if findings.get('asn_org') else ""
        pivots.append(_make_pivot(
            kind="external",
            severity="medium",
            label=f"Pivot on hoster: {asn_label}{org}",
            why="Threat actors prefer specific hosting providers. Searching Shodan/Censys for other hosts on the same ASN often surfaces sibling C2 servers in the same campaign.",
            external_url=f"https://search.censys.io/search?resource=hosts&q={quote(asn_label)}",
        ))

    if findings["open_ports"]:
        sample = ", ".join(str(p) for p in sorted(findings["open_ports"])[:6])
        pivots.append(_make_pivot(
            kind="note",
            severity="info",
            label=f"Exposed services on ports: {sample}",
            why="Service fingerprints can match this host to others running the same software stack (e.g. shared C2 framework). Search Shodan for the unusual ports on this list.",
            external_url=f"https://www.shodan.io/host/{quote(value)}",
        ))

    # Type-specific generic pivots — only added when nothing more interesting
    # was found. These echo the book's Chapter 3 Table 3.1 baseline.
    if ioc_type in ("ip", "ipv4"):
        if not any("VirusTotal" in (p.get("label") or "") for p in pivots):
            pivots.append(_make_pivot(
                kind="external",
                severity="info",
                label="Check passive DNS for this IP",
                why="See what domains have historically resolved to this IP. Often reveals other infrastructure co-hosted by the same operator.",
                external_url=f"https://www.virustotal.com/gui/ip-address/{quote(value)}/relations",
            ))

    if ioc_type == "domain":
        # crt.sh is always worth a pivot for domains
        pivots.append(_make_pivot(
            kind="external",
            severity="info",
            label="Certificate Transparency history",
            why="CT logs are cryptographically verifiable. Look for subdomains, alternate names, and other certs from the same operator.",
            external_url=f"https://crt.sh/?q={quote(value)}",
        ))
        pivots.append(_make_pivot(
            kind="external",
            severity="info",
            label="URLscan submissions",
            why="Has anyone scanned this domain in URLscan's sandbox? Sandbox replay shows the live behavior — redirects, payloads, scripts loaded — that static analysis misses.",
            external_url=f"https://urlscan.io/search/#domain:{quote(value)}",
        ))

    if ioc_type in ("md5", "sha1", "sha256"):
        pivots.append(_make_pivot(
            kind="external",
            severity="info",
            label="Search MalwareBazaar by hash",
            why="abuse.ch MalwareBazaar catalogues malware samples — gives family attribution, file metadata, signing information, and links to related samples.",
            external_url=f"https://bazaar.abuse.ch/browse.php?search=hash%3A{quote(value)}",
        ))

    if ioc_type == "cve":
        pivots.append(_make_pivot(
            kind="external",
            severity="high",
            label="CISA Known Exploited Vulnerabilities (KEV)",
            why="If this CVE is on CISA's KEV list, it's confirmed actively exploited in the wild — escalate priority.",
            external_url=f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search={quote(value)}",
        ))
        pivots.append(_make_pivot(
            kind="external",
            severity="medium",
            label="EPSS — exploit prediction score",
            why="EPSS gives a forward-looking probability (0–1) that this CVE will be exploited in the next 30 days. Useful for prioritizing among unpatched CVEs.",
            external_url=f"https://www.first.org/epss/data_stats?search={quote(value)}",
        ))

    # ============================================================
    # 4. POSITIVE CONFIRMATIONS (when nothing's wrong)
    # ============================================================
    if findings["vt_clean"] and findings["vt_malicious"] == 0 \
       and findings["abuse_score"] in (None, 0) \
       and not findings["feodo_tracker"] \
       and not findings["urlhaus_hit"] \
       and not findings["threatfox_hit"] \
       and not local["linked_actors"] \
       and not local["linked_families"]:
        pivots.append(_make_pivot(
            kind="note",
            severity="good",
            label="Clean across all configured backends",
            why=(
                "No malicious verdicts from VirusTotal, AbuseIPDB, abuse.ch family, "
                "or our local DB. This doesn't *prove* the IOC is benign — it could "
                "be too new for vendor coverage, or operator infrastructure that's "
                "not yet been reported. But it's a starting baseline."
            ),
        ))

    # Sort: critical → high → medium → info → good (good comes last, it's affirming
    # not actionable)
    order = {"critical": 0, "high": 1, "medium": 2, "info": 3, "good": 4}
    pivots.sort(key=lambda p: order.get(p["severity"], 5))

    return pivots
