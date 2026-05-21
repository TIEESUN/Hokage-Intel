"""
AI-driven campaign generator.

Two modes:

  - by_actor:    User enters an APT name (e.g. "Lazarus"). LLM lists that
                 actor's known named campaigns ("Contagious Interview",
                 "AppleJeus", "Operation Dream Job", etc). Each becomes a
                 draft campaign with our local IOCs/feeds attached.

  - by_country:  User enters a country (e.g. "USA"). LLM lists current/recent
                 named campaigns targeting that country. Each becomes a
                 draft campaign with our local data attached.

The LLM provides the *names and dossiers*. We provide the *evidence* by
matching against our existing data:
  - actor_iocs  -- if a campaign is attributed to an actor we have, link those IOCs
  - stealer_iocs -- if the campaign uses a family we have, link those IOCs
  - feeds       -- recent RSS/Telegram posts mentioning the campaign name

Draft-then-confirm: nothing is written to the campaigns table until the user
explicitly accepts a proposal. They can edit the proposed name, attribution,
and IOC selection before committing.
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field, asdict
from typing import Any, Optional

from .ai.providers import pick_provider
from .db import get_db, transaction
from .utils.timing import now_iso, short_id

log = logging.getLogger(__name__)


# Common 2-letter country codes + canonical names, for autocomplete/normalization
_COUNTRY_ALIASES = {
    "usa": "United States",  "us": "United States", "united states": "United States",
    "uk":  "United Kingdom", "gb": "United Kingdom", "britain": "United Kingdom",
    "uae": "United Arab Emirates",
    "russia": "Russia", "ru": "Russia",
    "china": "China",   "cn": "China",  "prc": "China",
    "iran":  "Iran",    "ir": "Iran",
    "north korea": "North Korea", "dprk": "North Korea", "kp": "North Korea",
    "south korea": "South Korea", "kr": "South Korea",
    "ukraine": "Ukraine", "ua": "Ukraine",
    "germany": "Germany", "de": "Germany",
    "japan":   "Japan",   "jp": "Japan",
    "india":   "India",   "in": "India",
    "israel":  "Israel",  "il": "Israel",
    "france":  "France",  "fr": "France",
}


def normalize_country(text: str) -> str:
    """Map common aliases to canonical country name."""
    t = (text or "").strip().lower()
    return _COUNTRY_ALIASES.get(t, text.strip())


@dataclass
class CampaignProposal:
    """Draft proposal — not yet a database row."""
    proposal_id:    str       # client-side id for accept calls
    name:           str       # campaign name (e.g. "Contagious Interview")
    description:    str
    attribution:    str       # actor name or "Unknown"
    actor_id:       Optional[str] = None  # matched against threat_actors.id
    family_ids:     list[str] = field(default_factory=list)
    target_sectors: list[str] = field(default_factory=list)
    target_countries: list[str] = field(default_factory=list)
    date_window:    Optional[str] = None  # free-form (LLM-provided)
    confidence:     str = "low"            # 'high' | 'medium' | 'low'
    sources_cited:  list[str] = field(default_factory=list)  # URLs from web search
    # Mapped local data — populated by mapper, not LLM:
    matched_actor_iocs:  list[dict] = field(default_factory=list)
    matched_stealer_iocs: list[dict] = field(default_factory=list)
    matched_feeds:       list[dict] = field(default_factory=list)
    ioc_match_count:     int = 0
    feed_match_count:    int = 0


# ---------------------------------------------------------------------------
# LLM call — uses whatever provider is configured
# ---------------------------------------------------------------------------

_PROMPT_BY_ACTOR = """\
You are a CTI analyst. List the most notable NAMED campaigns attributed to the threat actor "{query}".

Return ONLY a JSON array, no prose, no markdown. Each campaign object has these fields:
  - name:             the public campaign name (e.g. "Contagious Interview", "Operation Dream Job")
  - description:      ONE sentence, max 200 characters, on what this campaign did
  - attribution:      the actor name (echo back: "{query}")
  - target_sectors:   array of up to 4 sectors targeted
  - target_countries: array of up to 5 countries targeted (canonical names: "United States", "United Kingdom")
  - date_window:      approximate time period as a short string (e.g. "2023-2025" or "active 2024")
  - malware_families: array of up to 4 malware family names used
  - confidence:       "high" if this is well-documented in public reporting, "medium" if partial coverage, "low" if speculative
  - sources_cited:    array of AT MOST 2 canonical URLs (vendor blog posts, government advisories) — empty array if unknown

Return at most 6 campaigns. Prioritize the most-cited, most-impactful named campaigns. Do NOT invent campaign names — if you don't know specific named campaigns for this actor, return an empty array [].
Keep total response under 8000 tokens.
"""

_PROMPT_BY_COUNTRY = """\
You are a CTI analyst. List the most notable NAMED threat-actor campaigns targeting "{query}" in roughly the last 2-3 years.

Return ONLY a JSON array, no prose, no markdown. Each campaign object has these fields:
  - name:             the public campaign name
  - description:      ONE sentence, max 200 characters, on what this campaign did
  - attribution:      the attributed actor name (or "Unknown" if unattributed)
  - target_sectors:   array of up to 4 sectors targeted
  - target_countries: array of up to 5 countries targeted (should include "{query}")
  - date_window:      approximate time period as a short string
  - malware_families: array of up to 4 malware family names used
  - confidence:       "high" if well-documented, "medium" if partial, "low" if speculative
  - sources_cited:    array of AT MOST 2 canonical URLs (vendor blogs, gov advisories) — empty array if unknown

Return at most 6 campaigns. Prioritize the most significant. Do NOT invent campaign names — if uncertain, return an empty array [].
Keep total response under 8000 tokens.
"""


async def _call_llm(prompt: str) -> tuple[list[dict], str | None]:
    """Run the LLM and parse a JSON array out. Returns (array, error_or_None)."""
    cfg = pick_provider()
    if not cfg:
        return [], "No AI provider configured. Set one on /settings → AI providers."
    try:
        import litellm
    except ImportError:
        return [], "LiteLLM not installed. Install with `pip install litellm`."

    kwargs = {
        "model":    cfg.model,
        "messages": [{"role": "user", "content": prompt}],
        # Generous token budget — Lazarus alone has 6+ named campaigns each
        # with description + sources_cited URLs = easily 8-12k tokens for a
        # full response. Truncating yields invalid JSON; we'd rather pay
        # for the full response than fail parsing.
        "max_tokens": 16000,
        "timeout":    120,
    }
    if cfg.api_key:
        kwargs["api_key"] = cfg.api_key
    if cfg.base_url:
        kwargs["api_base"] = cfg.base_url

    try:
        resp = await litellm.acompletion(**kwargs)
        content = (resp.choices[0].message.content or "").strip()
    except Exception as e:
        msg = str(e)
        if "401" in msg or "authentication" in msg.lower():
            return [], "AI provider rejected the API key. Re-check it on /settings."
        if "rate" in msg.lower() and "limit" in msg.lower():
            return [], "AI provider rate-limited the request. Try again in a minute."
        return [], f"AI call failed: {msg[:200]}"

    return _parse_json_array_tolerant(content)


def _parse_json_array_tolerant(content: str) -> tuple[list[dict], str | None]:
    """Parse a JSON array from a noisy LLM response.

    Handles:
      - Markdown code fences ```json ... ```
      - Preamble text before the `[`
      - Trailing text after the `]`
      - TRUNCATION mid-object (LLM hit max_tokens with an incomplete record):
        we walk back from the cutoff to find the last complete `}`, then
        close the array. Better to recover 5 valid campaigns than fail on
        a 6th cut-off one.
    """
    if not content or not content.strip():
        return [], "Model returned an empty response."

    # Strip markdown code fences
    s = re.sub(r"^```(?:json)?\s*", "", content.strip())
    s = re.sub(r"\s*```\s*$", "", s)

    # Locate the array
    start = s.find("[")
    if start == -1:
        return [], f"Model didn't return a JSON array. Raw response: {content[:200]}"

    # Try the straightforward parse first
    end = s.rfind("]")
    if end > start:
        try:
            arr = json.loads(s[start : end + 1])
            if isinstance(arr, list):
                return arr, None
        except json.JSONDecodeError:
            pass  # fall through to recovery

    # Recovery: walk through the array character-by-character tracking brace
    # depth + string state, collecting complete top-level objects. When we
    # hit a parse failure or end of buffer, return whatever objects we
    # successfully collected.
    body = s[start + 1 :]  # everything after the opening `[`
    objects: list[str] = []
    depth = 0
    in_string = False
    escape = False
    cur_start: int | None = None

    for i, ch in enumerate(body):
        if escape:
            escape = False
            continue
        if ch == "\\" and in_string:
            escape = True
            continue
        if ch == '"':
            in_string = not in_string
            continue
        if in_string:
            continue

        if ch == "{":
            if depth == 0:
                cur_start = i
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0 and cur_start is not None:
                # We just completed a top-level object
                objects.append(body[cur_start : i + 1])
                cur_start = None
        elif ch == "]" and depth == 0:
            break  # end of array

    if not objects:
        return [], f"Could not extract any complete campaign objects from the response. Raw: {content[:300]}"

    # Parse each captured object individually — if one fails, skip it and
    # keep the others
    parsed: list[dict] = []
    skipped = 0
    for obj_text in objects:
        try:
            d = json.loads(obj_text)
            if isinstance(d, dict):
                parsed.append(d)
        except json.JSONDecodeError:
            skipped += 1
            continue
    if not parsed:
        return [], f"All {len(objects)} captured objects failed to parse. Raw: {content[:300]}"
    return parsed, None


# ---------------------------------------------------------------------------
# Local data mapper — given a proposal, attach platform IOCs/feeds
# ---------------------------------------------------------------------------

def _match_actor_id(actor_name: str) -> Optional[str]:
    """Best-effort actor lookup by name or alias."""
    if not actor_name or actor_name.lower() in ("unknown", "n/a", ""):
        return None
    conn = get_db()
    # Try exact name first
    r = conn.execute(
        "SELECT id FROM threat_actors WHERE LOWER(name) = LOWER(?) LIMIT 1",
        (actor_name,),
    ).fetchone()
    if r:
        return r["id"]
    # Try alias (case-insensitive substring match in JSON-encoded aliases)
    candidates = conn.execute(
        "SELECT id, name, aliases FROM threat_actors WHERE aliases IS NOT NULL"
    ).fetchall()
    target = actor_name.lower().strip()
    for c in candidates:
        try:
            aliases = json.loads(c["aliases"]) if c["aliases"] else []
            for a in aliases:
                if isinstance(a, str) and a.lower().strip() == target:
                    return c["id"]
        except Exception:
            continue
    return None


def _match_family_ids(family_names: list[str]) -> list[str]:
    """Best-effort family lookup by common_name or alias."""
    if not family_names:
        return []
    conn = get_db()
    out: list[str] = []
    for fname in family_names:
        if not fname:
            continue
        r = conn.execute(
            "SELECT id FROM malware_families WHERE LOWER(common_name) = LOWER(?) LIMIT 1",
            (fname,),
        ).fetchone()
        if r:
            out.append(r["id"])
            continue
        # Try aliases JSON
        candidates = conn.execute(
            "SELECT id, common_name, aliases FROM malware_families WHERE aliases IS NOT NULL"
        ).fetchall()
        t = fname.lower().strip()
        for c in candidates:
            try:
                aliases = json.loads(c["aliases"]) if c["aliases"] else []
                if any(isinstance(a, str) and a.lower().strip() == t for a in aliases):
                    out.append(c["id"])
                    break
            except Exception:
                pass
    return list(dict.fromkeys(out))  # dedupe, preserve order


def _attach_local_data(p: CampaignProposal, max_iocs: int = 50, max_feeds: int = 20) -> None:
    """Populate p.matched_actor_iocs, p.matched_stealer_iocs, p.matched_feeds
    by querying our local DB. Does not mutate the DB."""
    conn = get_db()
    p.actor_id = _match_actor_id(p.attribution)
    # If we couldn't match the LLM's family names directly, leave family_ids empty —
    # this gets surfaced as "matched 0 families" rather than guessing wildly
    # (the user can manually add families when accepting the proposal).

    # Match family IDs against the malware_families table
    if p.family_ids:
        p.family_ids = _match_family_ids([])  # cleared from caller — repopulate below

    # === Actor IOCs ===
    if p.actor_id:
        rows = conn.execute(
            """SELECT ioc_type, ioc_value, source, first_seen, last_seen
                 FROM actor_iocs
                WHERE actor_id = ?
                ORDER BY (last_seen IS NULL), last_seen DESC
                LIMIT ?""",
            (p.actor_id, max_iocs),
        ).fetchall()
        p.matched_actor_iocs = [dict(r) for r in rows]

    # === Stealer IOCs from any matched families ===
    if p.family_ids:
        placeholders = ",".join("?" * len(p.family_ids))
        rows = conn.execute(
            f"""SELECT family_id, indicator, indicator_type, source, first_seen, last_seen
                  FROM stealer_iocs
                 WHERE family_id IN ({placeholders})
                 ORDER BY ingested_at DESC
                 LIMIT ?""",
            (*p.family_ids, max_iocs),
        ).fetchall()
        p.matched_stealer_iocs = [dict(r) for r in rows]

    # === Feed items mentioning the campaign name ===
    # Free-text match on title or content. We try both the campaign name and
    # actor name as separate queries, combined via UNION.
    feed_terms = [p.name]
    if p.attribution and p.attribution.lower() not in ("unknown", "n/a"):
        feed_terms.append(p.attribution)
    seen_feed_ids: set[str] = set()
    feed_matches: list[dict] = []
    for term in feed_terms:
        if not term or len(term) < 3:
            continue
        like = f"%{term}%"
        rows = conn.execute(
            """SELECT id, source_name, title, url, published_at, severity
                 FROM feeds
                WHERE (title LIKE ? OR content LIKE ?)
                ORDER BY published_at DESC
                LIMIT ?""",
            (like, like, max_feeds),
        ).fetchall()
        for r in rows:
            if r["id"] in seen_feed_ids:
                continue
            seen_feed_ids.add(r["id"])
            feed_matches.append(dict(r))
    p.matched_feeds = feed_matches[:max_feeds]

    # Roll up counts
    p.ioc_match_count = len(p.matched_actor_iocs) + len(p.matched_stealer_iocs)
    p.feed_match_count = len(p.matched_feeds)


# ---------------------------------------------------------------------------
# Public entry point — generate proposals
# ---------------------------------------------------------------------------

async def generate_proposals(mode: str, query: str) -> dict:
    """Generate campaign proposals.

    mode  = 'actor' | 'country'
    query = the input string (APT name or country)

    Returns:
        {
          ok:        bool,
          mode:      str,
          query:     str,
          proposals: [CampaignProposal as dict, ...],
          error:     str | None,
        }
    """
    if mode not in ("actor", "country"):
        return {"ok": False, "error": "mode must be 'actor' or 'country'", "proposals": []}
    if not query or not query.strip():
        return {"ok": False, "error": "query is required", "proposals": []}

    if mode == "actor":
        prompt = _PROMPT_BY_ACTOR.format(query=query.strip())
    else:
        canon_country = normalize_country(query)
        prompt = _PROMPT_BY_COUNTRY.format(query=canon_country)

    arr, err = await _call_llm(prompt)
    if err:
        return {"ok": False, "error": err, "proposals": [], "mode": mode, "query": query}

    proposals: list[CampaignProposal] = []
    for i, item in enumerate(arr):
        if not isinstance(item, dict):
            continue
        # Family IDs need a separate resolution pass — LLM gives us names
        family_names = item.get("malware_families") or []
        if isinstance(family_names, str):
            family_names = [family_names]
        p = CampaignProposal(
            proposal_id=f"prop_{short_id()[:10]}_{i}",
            name=str(item.get("name", "Unnamed campaign"))[:200],
            description=str(item.get("description", ""))[:1000],
            attribution=str(item.get("attribution", "Unknown"))[:100],
            target_sectors=item.get("target_sectors") if isinstance(item.get("target_sectors"), list) else [],
            target_countries=item.get("target_countries") if isinstance(item.get("target_countries"), list) else [],
            date_window=item.get("date_window") if isinstance(item.get("date_window"), str) else None,
            confidence=item.get("confidence") if item.get("confidence") in ("high", "medium", "low") else "low",
            sources_cited=item.get("sources_cited") if isinstance(item.get("sources_cited"), list) else [],
        )
        # Resolve family names → ids before attaching IOCs
        p.family_ids = _match_family_ids(family_names if isinstance(family_names, list) else [])
        _attach_local_data(p)
        proposals.append(p)

    return {
        "ok":        True,
        "mode":      mode,
        "query":     query,
        "proposals": [asdict(p) for p in proposals],
    }


# ---------------------------------------------------------------------------
# Accept (commit) — turn a proposal into a real campaign row
# ---------------------------------------------------------------------------

def accept_proposal(p: dict) -> dict:
    """Commit one proposal as a real campaign row. Returns the new campaign id.

    The `p` dict is the proposal object as returned by generate_proposals,
    possibly edited by the user (name, description, IOC selection, etc).
    """
    campaign_id = "camp_" + short_id()[:14]
    ts = now_iso()

    # Build the ioc_ids JSON — combine matched actor_iocs + stealer_iocs values
    ioc_values: list[str] = []
    for r in (p.get("matched_actor_iocs") or []):
        ioc_values.append(r.get("ioc_value") or "")
    for r in (p.get("matched_stealer_iocs") or []):
        ioc_values.append(r.get("indicator") or "")
    ioc_values = [v for v in ioc_values if v]

    # Tags — sectors + countries flattened into a tag list for browse filtering
    tags = []
    tags.extend(p.get("target_sectors") or [])
    tags.extend(p.get("target_countries") or [])
    if p.get("confidence"):
        tags.append(f"confidence:{p['confidence']}")

    with transaction() as conn:
        conn.execute(
            """INSERT INTO campaigns
               (id, name, description, status, created_at, last_activity,
                analyst_notes, ioc_ids, tags, attribution)
               VALUES (?, ?, ?, 'growing', ?, ?, ?, ?, ?, ?)""",
            (
                campaign_id,
                str(p.get("name") or "Unnamed campaign")[:200],
                str(p.get("description") or "")[:2000],
                ts, ts,
                # Build a small analyst note from the LLM-provided context
                json.dumps({
                    "generated_by":   "ai_campaign_generator",
                    "date_window":    p.get("date_window"),
                    "sources_cited":  p.get("sources_cited") or [],
                    "feed_match_count": p.get("feed_match_count", 0),
                    "ioc_match_count":  p.get("ioc_match_count", 0),
                }),
                json.dumps(ioc_values),
                json.dumps(tags),
                str(p.get("attribution") or "")[:100],
            ),
        )

    return {"id": campaign_id, "ioc_count": len(ioc_values), "tags": tags}


# ---------------------------------------------------------------------------
# Autocomplete options from local DB
# ---------------------------------------------------------------------------

def autocomplete(mode: str, q: str, limit: int = 12) -> list[dict]:
    """Suggest actors/countries based on what's in our DB.

    For 'actor': return known threat_actors by name+aliases matching q.
    For 'country': return canonical country names (we don't filter by data
                   we already have because the LLM can answer for any country).
    """
    conn = get_db()
    q_norm = (q or "").strip().lower()
    if mode == "actor":
        if not q_norm:
            rows = conn.execute(
                "SELECT id, name FROM threat_actors ORDER BY name ASC LIMIT ?",
                (limit,),
            ).fetchall()
            return [{"label": r["name"], "value": r["name"], "actor_id": r["id"]} for r in rows]
        like = f"%{q_norm}%"
        rows = conn.execute(
            "SELECT id, name, aliases FROM threat_actors "
            "WHERE LOWER(name) LIKE ? OR LOWER(aliases) LIKE ? "
            "ORDER BY name ASC LIMIT ?",
            (like, like, limit),
        ).fetchall()
        return [{"label": r["name"], "value": r["name"], "actor_id": r["id"]} for r in rows]

    if mode == "country":
        # Suggest from a curated canonical list — better UX than the alias-key list
        canon = sorted(set(_COUNTRY_ALIASES.values()))
        if not q_norm:
            return [{"label": c, "value": c} for c in canon[:limit]]
        return [{"label": c, "value": c} for c in canon if q_norm in c.lower()][:limit]

    return []
