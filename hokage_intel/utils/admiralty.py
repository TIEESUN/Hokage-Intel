"""
Admiralty System scoring (NATO 6×6 evidence grading matrix).

The Admiralty System, adapted from naval intelligence for CTI use, scores
evidence on two independent dimensions:

  Source reliability — letter A through F:
    A — Completely reliable   (history of unmistakably accurate reporting)
    B — Usually reliable      (most often valid; occasional doubt)
    C — Fairly reliable       (mostly valid but lacks history)
    D — Not usually reliable  (frequent inaccuracies but produces useful data)
    E — Unreliable            (history of invalid reporting)
    F — Reliability cannot be judged

  Information credibility — digit 1 through 6:
    1 — Confirmed by other sources
    2 — Probably true      (consistent with other info)
    3 — Possibly true      (no corroborating info)
    4 — Doubtfully true    (contradicts other info)
    5 — Improbable
    6 — Truth cannot be judged

Following the book's guidance (Chapter 14, "Scoring evidence with the
Admiralty System"), defaults are anchored to ARTIFACT TYPE first, then
modified by source reliability:

  • A single IP address  →  default D4  (shared, rotated, reassigned)
  • Custom malware hash  →  default A2  (development artifacts persist)
  • Sector/geo targeting →  default B2  (strategic but not unique)

Source reliability THEN modifies the baseline: a custom malware hash that
came from MITRE (an A-grade source) stays A2; the same hash from a random
forum (D-grade source) drops to D2. We never UPGRADE — source can only
hold or lower the artifact-type baseline.

This matches the book's example output:
    "Custom Loader (A2), Infrastructure Overlap (C3),
     Targeting (B2), Shared IP Address (D4)"
"""
from __future__ import annotations

from typing import Optional


# -------------------------------------------------------------------------
# Artifact-type baselines (book's Chapter 14 defaults)
# -------------------------------------------------------------------------
#
# Format: ioc_type → (reliability_letter, credibility_digit, rationale)
#
# These are the BASELINE grades for the indicator itself, before source
# adjustment. They reflect how intrinsically attributive each artifact type
# is — IPs are shared and rotated, custom malware persists, sector targeting
# is strategic but ambiguous.

_ARTIFACT_BASELINES = {
    # Network artifacts — easily shared, rotated, abused
    "ip":      ("D", "4", "Single IPs are frequently shared, dynamically reassigned, and easily rotated"),
    "ipv4":    ("D", "4", "Single IPs are frequently shared, dynamically reassigned, and easily rotated"),
    "ipv6":    ("D", "4", "Single IPs are frequently shared, dynamically reassigned, and easily rotated"),

    # Domain artifacts — more attributive than IPs (registration takes effort)
    "domain":  ("C", "3", "Domains require registration but bulletproof registrars make them cheap to rotate"),
    "url":     ("C", "3", "URLs inherit domain attribution but specific paths often reveal more"),

    # Hash artifacts — strongest infrastructure attribution
    "md5":     ("B", "2", "File hashes are stable indicators but MD5 collisions and packing reduce uniqueness"),
    "sha1":    ("B", "2", "File hashes are stable but commodity tooling produces shared SHA1 across actors"),
    "sha256":  ("B", "2", "File hashes are stable indicators; SHA256 is collision-resistant"),

    # Mutex / pipe names / similar
    "mutex":   ("C", "3", "Mutex names can be unique to malware family but are easily changed"),

    # CVEs
    "cve":     ("A", "1", "CVE IDs are authoritative; exploit-confirmed CVEs are highest priority"),

    # Email / username (when used as IOCs)
    "email":   ("C", "3", "Email addresses can be unique attribution but are easily abandoned and recreated"),
    "username": ("C", "3", "Usernames can identify operators but reuse across services varies"),
}


# -------------------------------------------------------------------------
# Source reliability tiers
# -------------------------------------------------------------------------
#
# Source → reliability LETTER ONLY. The book is explicit: source reliability
# is independent of information credibility. A source's letter is a ceiling
# on the final grade (we never grade a B-source above the artifact's
# baseline reliability), but credibility comes from the artifact + corroboration.

_SOURCE_RELIABILITY = {
    # A — Completely reliable: official, peer-reviewed, cryptographically verifiable
    "mitre-attack":              "A",
    "mitre":                     "A",
    "mitre_attack":              "A",
    "malpedia":                  "A",
    "cisa":                      "A",
    "cisa_kev":                  "A",
    "crtsh":                     "A",  # CT logs are cryptographically verifiable
    "crt.sh":                    "A",
    "ssl_labs":                  "A",
    "ipinfo_lite":               "A",
    "shodan":                    "A",
    "shodan_internetdb":         "A",

    # B — Usually reliable: established vendors, curated open-source feeds
    "googletag":                 "B",
    "google_threat_intelligence": "B",
    "intezer":                   "B",
    "abusech":                   "B",
    "threatfox":                 "B",
    "urlhaus":                   "B",
    "malware_bazaar":            "B",
    "feodo_tracker":             "B",
    "yaraify":                   "B",
    "abuseipdb":                 "B",
    "virustotal":                "B",
    "urlscan":                   "B",
    "maltrail":                  "B",  # cites real reports, B-tier confidence
    "ransomware_live":           "B",
    "ip_detective":              "B",

    # C — Fairly reliable: community sources with mixed track record
    "alienvault_otx":            "C",
    "otx":                       "C",
    "rss":                       "C",
    "html":                      "C",
    "telegram":                  "C",
    "telegram_web":              "C",

    # F — Reliability cannot be judged: manual entry, unknown, or no source recorded
    "manual":                    "F",
}


# -------------------------------------------------------------------------
# Reliability + credibility labels (for tooltips / legend)
# -------------------------------------------------------------------------

RELIABILITY_LABELS = {
    "A": "Completely reliable",
    "B": "Usually reliable",
    "C": "Fairly reliable",
    "D": "Not usually reliable",
    "E": "Unreliable",
    "F": "Reliability cannot be judged",
}

CREDIBILITY_LABELS = {
    "1": "Confirmed by other sources",
    "2": "Probably true",
    "3": "Possibly true",
    "4": "Doubtfully true",
    "5": "Improbable",
    "6": "Truth cannot be judged",
}

RELIABILITY_DESCRIPTIONS = {
    "A": "History of unmistakably accurate reporting; authoritative source.",
    "B": "Most reporting is valid with occasional doubt; established vendor or curated feed.",
    "C": "Generally valid but limited history; community-sourced or unvetted.",
    "D": "Frequent inaccuracies but produces useful data; treat as a lead, not proof.",
    "E": "History of invalid reporting; corroborate before using.",
    "F": "Reliability has not been established; default for unknown sources.",
}

CREDIBILITY_DESCRIPTIONS = {
    "1": "Independently confirmed by other sources; treat as fact.",
    "2": "Consistent with other information held; high-confidence working assumption.",
    "3": "Plausible but uncorroborated; treat as a hypothesis to test.",
    "4": "Contradicts other information held; investigate the discrepancy.",
    "5": "Improbable given other information; likely false but document anyway.",
    "6": "No basis to judge truthfulness; treat as raw, ungraded data.",
}

# Reliability letter → UI color hint
_COLOR = {
    "A": "lime",     # strongest
    "B": "cyan",
    "C": "amber",
    "D": "magenta",
    "E": "red",
    "F": "violet",
}


# -------------------------------------------------------------------------
# Public API
# -------------------------------------------------------------------------

def _baseline_for(ioc_type: Optional[str]) -> tuple[str, str, str]:
    """Return (letter, digit, rationale) baseline for the artifact type.
    Falls back to ('F', '6', 'unknown type') if the type isn't recognized."""
    if not ioc_type:
        return ("F", "6", "No IOC type provided")
    key = ioc_type.lower().strip()
    return _ARTIFACT_BASELINES.get(
        key, ("F", "6", f"No baseline defined for type '{key}'")
    )


def _source_letter(source: Optional[str]) -> str:
    """Return the reliability LETTER for a source. Defaults to 'F'."""
    if not source:
        return "F"
    key = source.strip().lower().replace("-", "_").replace(".", "_")
    return _SOURCE_RELIABILITY.get(key, "F")


def grade(
    ioc_type: Optional[str] = None,
    source: Optional[str] = None,
) -> dict:
    """Compute the Admiralty grade for an IOC given its type and source.

    Algorithm (book's prescription):
      1. Start with the artifact-type BASELINE (D4 for IPs, A2 for hashes...)
      2. Take the source's reliability letter
      3. Final reliability = MAX (weakest) of baseline letter and source letter
         — i.e. an A-source can't promote a D-baseline IP above D, but a
         D-source CAN drag an A-baseline hash down to D.
      4. Credibility stays at the baseline digit (the artifact's intrinsic
         credibility doesn't change with source — that needs corroboration)

    Returns:
        {
          'code':                  'D4',
          'reliability':           'D',
          'credibility':           '4',
          'reliability_label':     'Not usually reliable',
          'credibility_label':     'Doubtfully true',
          'reliability_desc':      '...',
          'credibility_desc':      '...',
          'rationale':             '<why this baseline + how source adjusted>',
          'color':                 'magenta',
        }
    """
    base_r, base_c, rationale = _baseline_for(ioc_type)
    src_r = _source_letter(source)

    # Pick the WEAKER (later in alphabet) of baseline vs source
    final_r = max(base_r, src_r)

    # Build the human-readable rationale
    pieces = [f"Type baseline: {base_r}{base_c} — {rationale}"]
    if source:
        pieces.append(f"Source '{source}' is reliability {src_r} ({RELIABILITY_LABELS[src_r]})")
        if src_r > base_r:
            pieces.append(f"Source reliability weaker than baseline — final downgraded to {final_r}")
        elif src_r < base_r:
            pieces.append(f"Source is more reliable than the artifact baseline, but artifact type still caps the grade at {final_r}")
        else:
            pieces.append("Source reliability matches baseline")
    else:
        pieces.append("No source provided — using baseline reliability only")

    return {
        "code":                  f"{final_r}{base_c}",
        "reliability":           final_r,
        "credibility":           base_c,
        "reliability_label":     RELIABILITY_LABELS[final_r],
        "credibility_label":     CREDIBILITY_LABELS[base_c],
        "reliability_desc":      RELIABILITY_DESCRIPTIONS[final_r],
        "credibility_desc":      CREDIBILITY_DESCRIPTIONS[base_c],
        "rationale":             " · ".join(pieces),
        "color":                 _COLOR[final_r],
    }


# Backwards compat — old callers expect grade_detail(source)
def grade_detail(source: Optional[str], ioc_type: Optional[str] = None) -> dict:
    """Backwards-compat shim. New code should call grade(ioc_type, source) directly."""
    return grade(ioc_type=ioc_type, source=source)


def grade_for_source(source: Optional[str]) -> tuple[str, str]:
    """Backwards-compat: returns (reliability, credibility) for source alone.
    Prefer grade() with both type and source for accurate results."""
    g = grade(ioc_type=None, source=source)
    return (g["reliability"], g["credibility"])


def grade_string(source: Optional[str]) -> str:
    """Backwards-compat string form."""
    g = grade(ioc_type=None, source=source)
    return g["code"]


def legend() -> dict:
    """Return the full reliability + credibility tables for the UI legend panel."""
    return {
        "reliability": [
            {"letter": k, "label": v, "description": RELIABILITY_DESCRIPTIONS[k], "color": _COLOR[k]}
            for k, v in RELIABILITY_LABELS.items()
        ],
        "credibility": [
            {"digit": k, "label": v, "description": CREDIBILITY_DESCRIPTIONS[k]}
            for k, v in CREDIBILITY_LABELS.items()
        ],
        "artifact_defaults": [
            {"type": t, "default_code": f"{r}{c}", "rationale": rat}
            for t, (r, c, rat) in _ARTIFACT_BASELINES.items()
        ],
    }
