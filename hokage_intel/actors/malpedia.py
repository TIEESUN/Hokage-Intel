"""
Malpedia importer (encyclopedia path only).

Pulls three public, no-key endpoints:

  /api/get/actors      — meta for every actor: synonyms, country, description, refs
  /api/get/families    — meta for every malware family: common_name, platform, description, attribution
  /api/get/references  — every blog/report URL on Malpedia, mapped to its actors and families

What we get out of this that MITRE alone doesn't give us:

  * vendor-quoted analyst descriptions per actor
  * comprehensive malware family library (~3500 entries)
  * authoritative actor↔malware mapping — every APT lists its known families
  * extra blog/report references attached to each actor's external_refs

Strategy: enrich existing MITRE-imported actors when names match Malpedia
synonyms; insert Malpedia-only actors otherwise. Malware families go into
the `malware_families` table and join via `actor_families`.

NOTE: This module deliberately does NOT touch the `sources` or `feeds`
tables. Malpedia is encyclopedia-only — the library page hides outbound
URLs in JS, so it can't be cleanly ingested as a periodic feed source.
The references we do attach show up as additional rows on each actor's
detail page, not in /feeds.
"""
from __future__ import annotations

import json
import logging

from ..config import DATA_DIR
from ..db import get_db, transaction
from ..utils.http import http_get
from ..utils.timing import now_iso, sha256_id

log = logging.getLogger(__name__)


_BASE = "https://malpedia.caad.fkie.fraunhofer.de"
_ACTORS_URL    = f"{_BASE}/api/get/actors"
_FAMILIES_URL  = f"{_BASE}/api/get/families"
_REFERENCES_URL = f"{_BASE}/api/get/references"

_CACHE_DIR = DATA_DIR / "cache"
_ACTORS_CACHE   = _CACHE_DIR / "malpedia-actors.json"
_FAMILIES_CACHE = _CACHE_DIR / "malpedia-families.json"
_REFS_CACHE     = _CACHE_DIR / "malpedia-references.json"


def _ensure_cache_dir() -> None:
    _CACHE_DIR.mkdir(parents=True, exist_ok=True)


async def _download_json(url: str, cache_path) -> dict | None:
    _ensure_cache_dir()
    log.info("Downloading %s ...", url)
    resp = await http_get(
        "malpedia", url, timeout=120.0,
        headers={"User-Agent": "Hokage-Intel", "Accept": "application/json"},
    )
    if resp is None:
        log.warning("Malpedia download timed out: %s", url)
        return None
    if resp.status_code != 200:
        log.warning("Malpedia HTTP %s: %s", resp.status_code, url)
        return None
    try:
        data = resp.json()
    except Exception as e:
        log.warning("Malpedia JSON parse failed: %s", e)
        return None
    try:
        cache_path.write_text(json.dumps(data))
    except Exception as e:
        log.warning("Cache write failed: %s", e)
    return data


def _load_cached(path) -> dict | None:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text())
    except Exception:
        return None


def _slugify_name(name: str) -> str:
    return name.replace("_", " ").strip()


def _existing_actor_index() -> dict[str, str]:
    """Map every existing actor name + alias (lowercased) -> actor_id."""
    conn = get_db()
    rows = conn.execute("SELECT id, name, aliases FROM threat_actors").fetchall()
    out: dict[str, str] = {}
    for r in rows:
        names: set[str] = {r["name"].lower()}
        try:
            for a in json.loads(r["aliases"]) if r["aliases"] else []:
                if isinstance(a, str):
                    names.add(a.lower())
        except Exception:
            pass
        for n in names:
            out.setdefault(n, r["id"])
    return out


def _malpedia_actor_url(actor_id: str) -> str:
    return f"{_BASE}/actor/{actor_id}"


def _malpedia_family_url(family_id: str) -> str:
    return f"{_BASE}/details/{family_id}"


# ---------------------------------------------------------------------------
# Actor processing
# ---------------------------------------------------------------------------

def _normalize_actor(actor_id: str, raw: dict) -> dict:
    """Extract a flat per-actor record from a Malpedia /api/get/actors entry."""
    meta = raw.get("meta") or {}
    common_name = (
        raw.get("value")
        or raw.get("common_name")
        or _slugify_name(actor_id)
    )

    aliases: list[str] = []
    for k in ("synonyms", "aliases"):
        v = meta.get(k)
        if isinstance(v, list):
            aliases.extend([str(x).strip() for x in v if x])
    if "," in common_name:
        chunks = [c.strip() for c in common_name.split(",") if c.strip()]
        if len(chunks) > 1:
            common_name = chunks[0]
            for extra in chunks[1:]:
                if extra.lower() not in [a.lower() for a in aliases]:
                    aliases.append(extra)

    country = meta.get("country") or ""
    description = (raw.get("description") or meta.get("description") or "").strip()
    refs = []
    raw_refs = meta.get("refs") or raw.get("refs") or []
    if isinstance(raw_refs, list):
        for r in raw_refs:
            if isinstance(r, str) and r.strip().startswith("http"):
                refs.append(r.strip())

    return {
        "malpedia_id": actor_id,
        "common_name": common_name,
        "aliases": aliases,
        "country": country,
        "description": description,
        "refs": refs,
        "malpedia_url": _malpedia_actor_url(actor_id),
    }


async def _import_actors(actors_raw: dict, ts: str) -> tuple[int, int, dict[str, str]]:
    """Insert/enrich actors. Returns (enriched, inserted, malpedia_id -> our_actor_id)."""
    enriched = 0
    inserted = 0
    id_map: dict[str, str] = {}

    existing = _existing_actor_index()

    with transaction() as conn:
        for malpedia_id, raw in actors_raw.items():
            if not isinstance(raw, dict):
                continue
            n = _normalize_actor(malpedia_id, raw)

            search = [n["common_name"].lower()] + [a.lower() for a in n["aliases"]]
            match_id = None
            for s in search:
                if s in existing:
                    match_id = existing[s]
                    break

            ref_entries = [{
                "source": "Malpedia",
                "url": n["malpedia_url"],
                "external_id": n["malpedia_id"],
                "description": "Malpedia profile",
            }]
            for r in n["refs"][:30]:
                ref_entries.append({"source": "Malpedia bib", "url": r, "external_id": "", "description": ""})

            if match_id:
                row = conn.execute(
                    "SELECT name, aliases, description, external_refs, origin_country, source_dataset "
                    "FROM threat_actors WHERE id = ?",
                    (match_id,),
                ).fetchone()
                if not row:
                    continue
                # Merge aliases — case-insensitive dedupe, exclude actor's own canonical name
                try:
                    cur_aliases = json.loads(row["aliases"]) if row["aliases"] else []
                except Exception:
                    cur_aliases = []
                primary_name_lower = (row["name"] or "").lower()
                cleaned: list[str] = []
                seen: set[str] = {primary_name_lower}
                for a in cur_aliases:
                    if not a:
                        continue
                    al = a.lower()
                    if al not in seen:
                        cleaned.append(a)
                        seen.add(al)
                cur_aliases = cleaned
                for a in n["aliases"] + [n["common_name"]]:
                    if not a:
                        continue
                    al = a.lower()
                    if al not in seen:
                        cur_aliases.append(a)
                        seen.add(al)
                # Merge refs
                try:
                    cur_refs = json.loads(row["external_refs"]) if row["external_refs"] else []
                except Exception:
                    cur_refs = []
                cur_ref_urls = {r.get("url") for r in cur_refs if isinstance(r, dict)}
                for r in ref_entries:
                    if r["url"] not in cur_ref_urls:
                        cur_refs.append(r)
                        cur_ref_urls.add(r["url"])
                # Promote description if MITRE didn't supply one
                new_desc = row["description"] or ""
                if not new_desc.strip() and n["description"]:
                    new_desc = n["description"]
                # Tag source dataset
                src = row["source_dataset"] or ""
                if "malpedia" not in src:
                    src = (src + "+malpedia") if src else "malpedia"

                conn.execute(
                    """
                    UPDATE threat_actors SET
                      aliases         = ?,
                      external_refs   = ?,
                      origin_country  = COALESCE(NULLIF(origin_country, ''), ?),
                      description     = ?,
                      source_dataset  = ?,
                      updated_at      = ?
                     WHERE id = ?
                    """,
                    (
                        json.dumps(cur_aliases),
                        json.dumps(cur_refs),
                        n["country"], new_desc,
                        src, ts, match_id,
                    ),
                )
                _persist_extra(conn, match_id, n, ts)
                id_map[malpedia_id] = match_id
                enriched += 1
            else:
                actor_id = "actor_malp_" + sha256_id("malpedia", malpedia_id)[:12]
                conn.execute(
                    """
                    INSERT INTO threat_actors
                      (id, name, aliases, origin_country, suspected_origin,
                       motivation, first_seen, last_seen, target_sectors,
                       target_countries, ttps, software, description,
                       external_refs, source_dataset, updated_at)
                    VALUES (?, ?, ?, ?, '', '', '', '', '[]', '[]', '[]', '[]', ?, ?, 'malpedia', ?)
                    """,
                    (
                        actor_id, n["common_name"],
                        json.dumps(n["aliases"]),
                        n["country"], n["description"],
                        json.dumps(ref_entries),
                        ts,
                    ),
                )
                _persist_extra(conn, actor_id, n, ts)
                id_map[malpedia_id] = actor_id
                existing[n["common_name"].lower()] = actor_id
                for a in n["aliases"]:
                    existing.setdefault(a.lower(), actor_id)
                inserted += 1

    return enriched, inserted, id_map


def _persist_extra(conn, actor_id: str, n: dict, ts: str) -> None:
    extra = {
        "malpedia_id": n["malpedia_id"],
        "malpedia_url": n["malpedia_url"],
        "country": n["country"],
        "refs": n["refs"],
        "description_malpedia": n["description"],
    }
    conn.execute(
        """
        INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
        """,
        (f"actor_malpedia_extra:{actor_id}", json.dumps(extra), ts),
    )


# ---------------------------------------------------------------------------
# Malware family processing
# ---------------------------------------------------------------------------

def _normalize_family(family_id: str, raw: dict) -> dict:
    meta = raw.get("meta") or {}
    common_name = (
        raw.get("common_name")
        or meta.get("common_name")
        or family_id.split(".", 1)[-1]
    )
    platform = ""
    if "." in family_id:
        platform = family_id.split(".", 1)[0]

    description = (raw.get("description") or meta.get("description") or "").strip()
    aliases = []
    for k in ("synonyms", "aliases"):
        v = raw.get(k) or meta.get(k)
        if isinstance(v, list):
            aliases.extend([str(x).strip() for x in v if x])

    urls = []
    raw_urls = raw.get("urls") or meta.get("urls") or []
    if isinstance(raw_urls, list):
        for u in raw_urls:
            if isinstance(u, str) and u.startswith("http"):
                urls.append(u)

    attribution = raw.get("attribution") or meta.get("attribution") or []
    if not isinstance(attribution, list):
        attribution = []

    updated = raw.get("updated") or meta.get("updated") or ""

    return {
        "family_id": family_id,
        "common_name": common_name,
        "platform": platform,
        "description": description,
        "aliases": aliases,
        "urls": urls,
        "attribution": [str(a) for a in attribution if a],
        "updated": updated,
        "malpedia_url": _malpedia_family_url(family_id),
    }


async def _import_families(families_raw: dict, ts: str) -> int:
    inserted = 0
    with transaction() as conn:
        for family_id, raw in families_raw.items():
            if not isinstance(raw, dict):
                continue
            f = _normalize_family(family_id, raw)
            conn.execute(
                """
                INSERT INTO malware_families
                  (id, common_name, platform, description, aliases,
                   actors, urls, malpedia_url, updated, source_dataset, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'malpedia', ?)
                ON CONFLICT(id) DO UPDATE SET
                  common_name  = excluded.common_name,
                  platform     = excluded.platform,
                  description  = excluded.description,
                  aliases      = excluded.aliases,
                  actors       = excluded.actors,
                  urls         = excluded.urls,
                  malpedia_url = excluded.malpedia_url,
                  updated      = excluded.updated,
                  updated_at   = excluded.updated_at
                """,
                (
                    f["family_id"], f["common_name"], f["platform"],
                    f["description"], json.dumps(f["aliases"]),
                    json.dumps(f["attribution"]),
                    json.dumps(f["urls"]), f["malpedia_url"], f["updated"],
                    ts,
                ),
            )
            inserted += 1
    return inserted


def _link_actors_to_families(families_raw: dict, ts: str) -> int:
    existing = _existing_actor_index()
    links = 0
    with transaction() as conn:
        conn.execute("DELETE FROM actor_families WHERE source = 'malpedia'")
        for family_id, raw in families_raw.items():
            if not isinstance(raw, dict):
                continue
            f = _normalize_family(family_id, raw)
            for actor_name in f["attribution"]:
                aid = existing.get(actor_name.lower())
                if not aid:
                    continue
                try:
                    conn.execute(
                        "INSERT OR IGNORE INTO actor_families (actor_id, family_id, source) VALUES (?, ?, 'malpedia')",
                        (aid, family_id),
                    )
                    links += 1
                except Exception:
                    continue
    return links


# ---------------------------------------------------------------------------
# References — encyclopedia-only (NO feeds-table side effect)
# ---------------------------------------------------------------------------

async def _import_references_for_actors(refs_raw, ts: str) -> int:
    """Add references as additional external_refs on each actor.

    Deliberately does NOT insert rows into the `feeds` table — Malpedia
    references live on the actor detail page, not in the recent-feeds
    timeline. This keeps Malpedia an encyclopedia-only integration.
    """
    existing = _existing_actor_index()
    actor_refs: dict[str, list[dict]] = {}

    items: list[tuple[str, dict]] = []
    if isinstance(refs_raw, dict):
        for url, meta in refs_raw.items():
            if isinstance(meta, dict):
                items.append((url, meta))
    elif isinstance(refs_raw, list):
        for entry in refs_raw:
            if not isinstance(entry, dict):
                continue
            url = entry.get("url") or entry.get("link")
            if url:
                items.append((url, entry))

    for url, meta in items:
        title = (meta.get("title") or "").strip()
        date = meta.get("date") or ""
        actors_named = meta.get("actors") or []
        if not isinstance(actors_named, list):
            continue
        for a_name in actors_named:
            aid = existing.get(str(a_name).lower())
            if not aid:
                continue
            actor_refs.setdefault(aid, []).append({
                "source": "Malpedia ref",
                "url": url,
                "external_id": date,
                "description": title,
            })

    added = 0
    with transaction() as conn:
        for aid, new_refs in actor_refs.items():
            row = conn.execute(
                "SELECT external_refs FROM threat_actors WHERE id = ?", (aid,)
            ).fetchone()
            if not row:
                continue
            try:
                cur_refs = json.loads(row["external_refs"]) if row["external_refs"] else []
            except Exception:
                cur_refs = []
            cur_urls = {r.get("url") for r in cur_refs if isinstance(r, dict)}
            for r in new_refs:
                if r["url"] not in cur_urls:
                    cur_refs.append(r)
                    cur_urls.add(r["url"])
                    added += 1
            conn.execute(
                "UPDATE threat_actors SET external_refs = ?, updated_at = ? WHERE id = ?",
                (json.dumps(cur_refs), ts, aid),
            )
    return added


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

async def import_malpedia(force: bool = False) -> dict:
    """Run the full three-step Malpedia import (encyclopedia only)."""
    ts = now_iso()

    actors_data = None if force else _load_cached(_ACTORS_CACHE)
    if actors_data is None:
        actors_data = await _download_json(_ACTORS_URL, _ACTORS_CACHE)
    if actors_data is None or not isinstance(actors_data, dict):
        return {"ok": False, "error": "Could not fetch /api/get/actors. Check your internet connection."}

    families_data = None if force else _load_cached(_FAMILIES_CACHE)
    if families_data is None:
        families_data = await _download_json(_FAMILIES_URL, _FAMILIES_CACHE)
    if families_data is None or not isinstance(families_data, dict):
        return {"ok": False, "error": "Could not fetch /api/get/families."}

    refs_data = None if force else _load_cached(_REFS_CACHE)
    if refs_data is None:
        refs_data = await _download_json(_REFERENCES_URL, _REFS_CACHE)
    # refs are optional — if they fail we still complete the rest

    log.info(
        "Malpedia: %d actors / %d families / %s refs",
        len(actors_data), len(families_data),
        len(refs_data) if refs_data else "skipped",
    )

    enriched, inserted, _id_map = await _import_actors(actors_data, ts)
    family_count = await _import_families(families_data, ts)
    link_count = _link_actors_to_families(families_data, ts)
    ref_count = 0
    if refs_data is not None:
        ref_count = await _import_references_for_actors(refs_data, ts)

    return {
        "ok": True,
        "actors_enriched": enriched,
        "actors_inserted": inserted,
        "actors_total_in_dataset": len(actors_data),
        "families_imported": family_count,
        "actor_family_links": link_count,
        "extra_refs_attached": ref_count,
        "imported_at": ts,
    }
