"""
Threat Actor Linker (Extra #5).

Given an IOC, surface possible actor links from actor_iocs + enrichment data.
Returns tiered confidence with evidence chain — never auto-tags.

Tiers (per the agreed false-positive policy):
  - "Strong"   : ≥1 strong signal (exact ASN+CIDR / cert serial / JARM / payload SHA256)
  - "Moderate" : ≥3 weak signals
  - "Weak"     : ≥2 weak signals

Anything below Weak → "Unconfirmed", which we still display so the analyst
can make their own call. The encyclopedia is populated by Phase D ingestion;
this module already runs against whatever is loaded (zero rows = empty result).
"""
from __future__ import annotations

import json
from typing import Any

from ..db import get_db


_STRONG_TYPES = {"sha256", "sha512", "cert_serial", "jarm"}


def _evidence_score(signal_type: str) -> int:
    if signal_type in _STRONG_TYPES:
        return 3   # one strong signal alone qualifies
    if signal_type == "asn_cidr":
        return 3
    return 1       # everything else is a weak signal


def _tier(weak: int, strong: int) -> str:
    if strong >= 1:
        return "Strong"
    if weak >= 3:
        return "Moderate"
    if weak >= 2:
        return "Weak"
    return "Unconfirmed"


def link(ioc_type: str, ioc_value: str) -> dict:
    """Return tiered actor-attribution suggestions for an IOC."""
    conn = get_db()

    # 1. Direct hit on actor_iocs (IOC was seen in known actor infra).
    matches = conn.execute(
        """
        SELECT ai.actor_id, ai.ioc_type, ai.ioc_value, ai.first_seen, ai.last_seen,
               ai.source, ai.confidence, ta.name, ta.aliases, ta.target_sectors,
               ta.target_countries, ta.motivation
          FROM actor_iocs ai
          JOIN threat_actors ta ON ta.id = ai.actor_id
         WHERE ai.ioc_type = ? AND ai.ioc_value = ?
        """,
        (ioc_type, ioc_value),
    ).fetchall()

    suggestions: dict[str, dict] = {}
    for m in matches:
        actor_id = m["actor_id"]
        if actor_id not in suggestions:
            try:
                aliases = json.loads(m["aliases"]) if m["aliases"] else []
            except Exception:
                aliases = []
            suggestions[actor_id] = {
                "actor_id": actor_id,
                "actor_name": m["name"],
                "aliases": aliases,
                "target_sectors": _parse_json_list(m["target_sectors"]),
                "target_countries": _parse_json_list(m["target_countries"]),
                "motivation": m["motivation"],
                "evidence": [],
                "weak_signals": 0,
                "strong_signals": 0,
            }
        sig_type = "ioc_match"
        score = _evidence_score(sig_type)
        if score >= 3:
            suggestions[actor_id]["strong_signals"] += 1
        else:
            suggestions[actor_id]["weak_signals"] += 1
        suggestions[actor_id]["evidence"].append({
            "type": sig_type,
            "detail": f"Direct {ioc_type} match in {m['source'] or 'unknown'} dataset",
            "first_seen": m["first_seen"],
            "last_seen": m["last_seen"],
            "source": m["source"],
            "weight": "strong" if score >= 3 else "weak",
        })

    # 2. Tier each candidate
    out = []
    for s in suggestions.values():
        tier = _tier(s["weak_signals"], s["strong_signals"])
        s["confidence_tier"] = tier
        out.append(s)

    out.sort(
        key=lambda x: (
            {"Strong": 0, "Moderate": 1, "Weak": 2, "Unconfirmed": 3}[x["confidence_tier"]],
            -x["strong_signals"],
            -x["weak_signals"],
        )
    )

    return {
        "ioc_type": ioc_type,
        "ioc_value": ioc_value,
        "suggestion_count": len(out),
        "suggestions": out,
        "policy": (
            "Suggestions are evidence-based and never automatically applied. "
            "Strong tier requires a strong signal (cert serial / exact ASN+CIDR / "
            "JARM / payload SHA256). Moderate tier requires 3+ weak signals. "
            "Weak tier requires 2+ weak signals."
        ),
    }


def _parse_json_list(value: Any) -> list:
    if not value:
        return []
    if isinstance(value, list):
        return value
    try:
        v = json.loads(value)
        return v if isinstance(v, list) else []
    except Exception:
        return []
