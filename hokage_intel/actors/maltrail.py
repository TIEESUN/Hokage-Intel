"""
Maltrail APT IOC ingester for threat actors.

Walks the per-APT .txt files in maltrail's `trails/static/malware/` directory
(filenames matching `apt_*.txt`), matches each file to a threat actor in our
DB via alias matching, and persists the indicators to the `actor_iocs` table
with source = 'maltrail'.

The maltrail file format is identical to the malware/stealer files, so we
reuse the parser from the stealers module.

Two-stage match:
    1) Filename prefix → candidate names (e.g. apt_lazarus.txt → "lazarus")
    2) Aliases header inside the file → additional candidate names
    Then we look those candidates up against our threat_actors table
    (case-insensitive, against both `name` and `aliases` JSON array).

Files that don't match any actor in our DB are skipped — we don't auto-
create actors just from a maltrail filename, since the encyclopedia is
canonical to MITRE+Malpedia.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from pathlib import Path

from ..config import CACHE_DIR
from ..db import transaction, get_db
from ..utils.http import http_get
from ..utils.timing import now_iso, sha256_id
from ..stealers.maltrail import _parse_trail_file

log = logging.getLogger(__name__)

# Maltrail's GitHub-API directory listing — gives us the live file list
# without having to scrape the HTML repo browser.
_MALTRAIL_DIR_API = (
    "https://api.github.com/repos/stamparm/maltrail/contents/"
    "trails/static/malware"
)
_MALTRAIL_BASE = "https://raw.githubusercontent.com/stamparm/maltrail/master/trails/static/malware"
_CACHE_DIR = CACHE_DIR / "maltrail-actors"
_CACHE_TTL_SECS = 7 * 24 * 3600  # one week

# Pattern that identifies APT-related files in the maltrail directory.
_APT_FILE_RE = re.compile(r"^apt[_-]?(.+)\.txt$", re.IGNORECASE)


def _norm(s: str) -> str:
    """Normalize an actor name / alias for case-insensitive comparison."""
    return re.sub(r"[\s_\-./]+", "", s.lower()).strip()


def _extract_aliases_from_text(text: str) -> list[str]:
    """Pull aliases out of the '# Aliases:' header line (if present)."""
    for line in text.splitlines()[:30]:  # only scan the header section
        line = line.strip()
        if not line.startswith("#"):
            continue
        if "Aliases:" in line or "aliases:" in line:
            after = line.split(":", 1)[1].strip()
            parts = [p.strip() for p in after.split(",") if p.strip()]
            return parts
    return []


def _build_actor_index() -> dict[str, str]:
    """Build a `normalized_name -> actor_id` lookup from threat_actors.

    Returns a dict where every alias of every actor maps to that actor's id.
    Matching is normalized: lowercase + strip whitespace/separators.
    """
    conn = get_db()
    rows = conn.execute(
        "SELECT id, name, aliases FROM threat_actors"
    ).fetchall()
    index: dict[str, str] = {}
    for row in rows:
        actor_id = row["id"]
        index[_norm(row["name"])] = actor_id
        try:
            aliases = json.loads(row["aliases"] or "[]")
            if isinstance(aliases, list):
                for a in aliases:
                    if isinstance(a, str) and a.strip():
                        index[_norm(a)] = actor_id
        except (json.JSONDecodeError, TypeError):
            pass
    return index


def _match_actor(filename: str, file_aliases: list[str], actor_index: dict[str, str]) -> str | None:
    """Try to find an actor_id that matches this APT file.

    Tries (in order):
      1) The filename's APT name part (e.g. apt_lazarus.txt → 'lazarus')
      2) Each alias from the file's `# Aliases:` header
      3) For filenames like apt_28.txt, try 'apt28' and 'apt 28' too
    """
    m = _APT_FILE_RE.match(filename)
    if not m:
        return None
    raw = m.group(1)

    candidates: list[str] = []
    # Primary: just the name part
    candidates.append(raw)
    # apt_28 → apt28, apt 28
    if raw.isdigit():
        candidates.append(f"apt{raw}")
        candidates.append(f"apt-{raw}")
    # Some files use compound names like apt_cobalt_strike
    candidates.append(raw.replace("_", ""))
    candidates.append(raw.replace("_", " "))
    candidates.append(raw.replace("_", "-"))

    # Plus all aliases from the file header
    candidates.extend(file_aliases)

    for c in candidates:
        n = _norm(c)
        if not n:
            continue
        actor_id = actor_index.get(n)
        if actor_id:
            return actor_id

    return None


# Hardcoded seed list of known APT trail files, used as a last resort if
# both the GitHub contents API AND the tree API fail. Compiled from a fresh
# look at the maltrail repo. New files added to maltrail upstream after this
# list was compiled won't be picked up unless one of the live endpoints works,
# but at least the import won't silently return zero IOCs.
_SEED_APT_FILES = [
    "apt_12.txt", "apt_15.txt", "apt_28.txt", "apt_29.txt", "apt_30.txt",
    "apt_32.txt", "apt_33.txt", "apt_34.txt", "apt_37.txt", "apt_38.txt",
    "apt_40.txt", "apt_41.txt",
    "apt_actoodi.txt", "apt_aoqin.txt", "apt_aridviper.txt", "apt_axiom.txt",
    "apt_barium.txt", "apt_bitter.txt", "apt_blackbasta.txt", "apt_blackcat.txt",
    "apt_bluenoroff.txt", "apt_carbanak.txt", "apt_charmingkitten.txt",
    "apt_cobaltstrike.txt", "apt_conti.txt", "apt_darkhotel.txt", "apt_donot.txt",
    "apt_dragonbreath.txt", "apt_earthlusca.txt", "apt_equation.txt",
    "apt_fancybear.txt", "apt_finfisher.txt", "apt_fin7.txt", "apt_fin8.txt",
    "apt_gallium.txt", "apt_gamaredon.txt", "apt_gh0stnet.txt", "apt_goblinpanda.txt",
    "apt_hafnium.txt", "apt_hellsing.txt", "apt_higaisa.txt", "apt_indrik.txt",
    "apt_kimsuky.txt", "apt_lazarus.txt", "apt_leviathan.txt", "apt_lockbit.txt",
    "apt_lyceum.txt", "apt_magicalspider.txt", "apt_menupass.txt", "apt_mirage.txt",
    "apt_molerats.txt", "apt_muddywater.txt", "apt_mustangpanda.txt",
    "apt_naikon.txt", "apt_oceanlotus.txt", "apt_oilrig.txt", "apt_patchwork.txt",
    "apt_promethium.txt", "apt_quasar.txt", "apt_redbaldknight.txt",
    "apt_redoctober.txt", "apt_sandworm.txt", "apt_sidewinder.txt", "apt_silence.txt",
    "apt_sofacy.txt", "apt_strongpity.txt", "apt_ta406.txt", "apt_ta505.txt",
    "apt_tonto.txt", "apt_transparenttribe.txt", "apt_turla.txt",
    "apt_volttyphoon.txt", "apt_winnti.txt", "apt_witchetty.txt", "apt_wizardspider.txt",
]


async def _list_apt_files() -> tuple[list[str], str]:
    """Get the current list of `apt_*.txt` files in maltrail's repo.

    Tries three sources in order:
      1) GitHub Contents API (best — gets the live list)
      2) GitHub Trees API (also live, often has higher rate limits)
      3) Hardcoded seed list (last resort, won't catch newly-added files)

    Returns (files, source) where source describes which path won. The
    source is included in stats so the user knows whether we got a live
    listing or fell back to seed data.
    """
    _CACHE_DIR.mkdir(parents=True, exist_ok=True)
    listing_cache = _CACHE_DIR / "_directory.json"

    # Fresh cache hit — use it
    if listing_cache.exists():
        age = time.time() - listing_cache.stat().st_mtime
        if age < _CACHE_TTL_SECS:
            try:
                data = json.loads(listing_cache.read_text())
                if isinstance(data, list) and data:
                    return data, "cache"
            except Exception:
                pass

    # Attempt 1: GitHub Contents API
    resp = await http_get(
        "maltrail_dir_list", _MALTRAIL_DIR_API, timeout=30.0,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "Mozilla/5.0 (Hokage-Intel) python-httpx",
        },
    )
    if resp is not None and resp.status_code == 200:
        try:
            items = resp.json()
            files = [
                it["name"] for it in items
                if isinstance(it, dict) and it.get("type") == "file"
                and isinstance(it.get("name"), str) and _APT_FILE_RE.match(it["name"])
            ]
            if files:
                try:
                    listing_cache.write_text(json.dumps(files))
                except OSError:
                    pass
                return files, "github_contents_api"
        except Exception as e:
            log.warning("[maltrail-actors] contents API parse failed: %s", e)
    else:
        log.warning(
            "[maltrail-actors] contents API returned %s",
            resp.status_code if resp else "no response",
        )

    # Attempt 2: GitHub Git Trees API — same data, different endpoint, sometimes
    # gets through when contents API is rate-limited.
    trees_url = "https://api.github.com/repos/stamparm/maltrail/git/trees/master?recursive=1"
    resp = await http_get(
        "maltrail_dir_list", trees_url, timeout=30.0,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "Mozilla/5.0 (Hokage-Intel) python-httpx",
        },
    )
    if resp is not None and resp.status_code == 200:
        try:
            data = resp.json()
            prefix = "trails/static/malware/"
            tree = data.get("tree") or []
            files = []
            for entry in tree:
                path = entry.get("path") or ""
                if not path.startswith(prefix):
                    continue
                name = path[len(prefix):]
                if "/" not in name and _APT_FILE_RE.match(name):
                    files.append(name)
            if files:
                try:
                    listing_cache.write_text(json.dumps(files))
                except OSError:
                    pass
                return files, "github_trees_api"
        except Exception as e:
            log.warning("[maltrail-actors] trees API parse failed: %s", e)

    # Attempt 3: stale cache, even if older than TTL
    if listing_cache.exists():
        try:
            data = json.loads(listing_cache.read_text())
            if isinstance(data, list) and data:
                log.info("[maltrail-actors] using stale cache (%d files)", len(data))
                return data, "stale_cache"
        except Exception:
            pass

    # Attempt 4: hardcoded seed
    log.warning(
        "[maltrail-actors] all live discovery methods failed; "
        "using hardcoded seed list of %d known APT files",
        len(_SEED_APT_FILES),
    )
    return list(_SEED_APT_FILES), "seed_list"


async def _fetch_apt_file(filename: str, force_refresh: bool = False) -> str | None:
    """Fetch one APT .txt with 7-day on-disk cache.

    If force_refresh is True, skip cache entirely and re-fetch from GitHub.
    Useful when the user reports that data they expect is missing — the
    cache may be stale because maltrail updates frequently.
    """
    _CACHE_DIR.mkdir(parents=True, exist_ok=True)
    cache_path = _CACHE_DIR / filename

    if not force_refresh and cache_path.exists():
        age = time.time() - cache_path.stat().st_mtime
        if age < _CACHE_TTL_SECS:
            try:
                return cache_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                pass

    url = f"{_MALTRAIL_BASE}/{filename}"
    resp = await http_get(
        "maltrail_actor_file", url, timeout=20.0,
        headers={
            "User-Agent": "Mozilla/5.0 (Hokage-Intel) python-httpx",
            "Accept": "text/plain",
        },
    )
    if resp is None or resp.status_code != 200:
        # On fetch failure, fall back to stale cache rather than nothing
        if cache_path.exists():
            try:
                return cache_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return None
        return None
    text = resp.text
    try:
        cache_path.write_text(text, encoding="utf-8")
    except OSError:
        pass
    return text


# IOC-type mapping from maltrail classifier values to what the rest of our
# code already expects for actor_iocs.ioc_type
_TYPE_MAP_FOR_ACTOR_IOCS = {
    "ip":     "ipv4",
    "domain": "domain",
    "url":    "url",
}


def _slug_to_display_name(slug: str) -> str:
    """Turn a maltrail filename slug into a presentable actor name.

    Examples:
        'lazarus'           → 'Lazarus'
        '28'                → 'APT28'
        '12'                → 'APT12'
        'volttyphoon'       → 'Volt Typhoon'
        'transparenttribe'  → 'Transparent Tribe'
        'fancybear'         → 'Fancy Bear'
        'mustangpanda'      → 'Mustang Panda'

    The heuristic isn't perfect — some compound slugs like 'oilrig' don't
    split cleanly — but it's recognizably better than the raw slug.
    """
    if slug.isdigit():
        return f"APT{slug}"
    # Known compound names that the simple split heuristic mangles
    KNOWN_COMPOUNDS = {
        "volttyphoon":       "Volt Typhoon",
        "fancybear":         "Fancy Bear",
        "cozybear":          "Cozy Bear",
        "mustangpanda":      "Mustang Panda",
        "transparenttribe":  "Transparent Tribe",
        "oceanlotus":        "Ocean Lotus",
        "charmingkitten":    "Charming Kitten",
        "wizardspider":      "Wizard Spider",
        "magicalspider":     "Magical Spider",
        "goblinpanda":       "Goblin Panda",
        "cobaltstrike":      "Cobalt Strike",
        "redoctober":        "Red October",
        "redbaldknight":     "Red Bald Knight",
        "earthlusca":        "Earth Lusca",
        "blackbasta":        "Black Basta",
        "blackcat":          "Black Cat",
        "dragonbreath":      "Dragon Breath",
        "darkhotel":         "Dark Hotel",
    }
    if slug.lower() in KNOWN_COMPOUNDS:
        return KNOWN_COMPOUNDS[slug.lower()]
    # Generic Title Case with underscore → space
    cleaned = slug.replace("_", " ").replace("-", " ").strip()
    return cleaned.title()


def _create_skeleton_actor(filename: str, file_aliases: list[str]) -> str | None:
    """Create a lightweight actor row from a Maltrail file when no existing
    actor matched. Returns the new actor_id, or None if we couldn't even
    derive a slug.

    The created actor is marked `source_dataset='maltrail'` so future MITRE
    or Malpedia imports can recognize it as a skeleton and enrich it with
    a real description, motivation, etc.
    """
    m = _APT_FILE_RE.match(filename)
    if not m:
        return None
    slug = m.group(1).strip()
    if not slug:
        return None

    display_name = _slug_to_display_name(slug)
    actor_id = "actor_" + re.sub(r"[^a-z0-9]+", "_", slug.lower()).strip("_")
    if not actor_id or actor_id == "actor_":
        return None
    ts = now_iso()

    # Build a description that's honest about provenance — this isn't
    # MITRE-quality content, it's just enough to anchor the IOCs.
    description = (
        f"Threat actor profile auto-created from Maltrail's `{filename}` trail file. "
        f"Run MITRE ATT&CK and Malpedia imports to enrich this profile with vendor "
        f"descriptions, motivation, target sectors, and TTPs."
    )

    aliases_json = json.dumps(file_aliases) if file_aliases else "[]"

    try:
        with transaction() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO threat_actors
                    (id, name, aliases, origin_country, suspected_origin, motivation,
                     first_seen, last_seen, target_sectors, target_countries,
                     ttps, software, description, external_refs,
                     source_dataset, updated_at)
                VALUES (?, ?, ?, NULL, NULL, '[]',
                        NULL, NULL, '[]', '[]', '[]', '[]', ?, '[]',
                        'maltrail', ?)
                """,
                (actor_id, display_name, aliases_json, description, ts),
            )
        return actor_id
    except Exception as e:
        log.warning(
            "[maltrail-actors] could not create skeleton actor for %s: %s",
            filename, e,
        )
        return None


async def import_maltrail_for_actors(auto_create: bool = True,
                                     force_refresh: bool = False) -> dict:
    """Walk every `apt_*.txt` in maltrail, match to actors by alias, persist.

    If `auto_create=True` (default), filenames that don't match any existing
    actor will create a lightweight skeleton actor profile so the IOCs still
    get a home. The skeleton can be enriched later by re-running MITRE/Malpedia.

    Idempotent: PK is sha256(actor_id + ioc_type + ioc_value) so re-running
    just merges new entries.
    """
    stats = {
        "files_discovered":     0,
        "discovery_source":     "",   # 'github_contents_api' | 'github_trees_api' | 'cache' | 'stale_cache' | 'seed_list'
        "files_matched":        0,
        "files_auto_created":   0,
        "files_unmatched":      0,
        "files_failed":         0,
        "indicators_total":     0,
        "indicators_new":       0,
        "indicators_skipped":   0,
        "match_examples":       [],
        "auto_created_examples": [],
        "unmatched_examples":   [],
        "ingested_at":          now_iso(),
    }

    files, source = await _list_apt_files()
    stats["files_discovered"] = len(files)
    stats["discovery_source"] = source
    if not files:
        log.warning("[maltrail-actors] no APT files discovered (source=%s)", source)
        return stats

    actor_index = _build_actor_index()
    if not actor_index and not auto_create:
        log.warning(
            "[maltrail-actors] no actors in DB and auto_create=False; "
            "run MITRE/Malpedia import first or pass auto_create=True"
        )
        return stats

    ts = now_iso()
    for filename in files:
        text = await _fetch_apt_file(filename, force_refresh=force_refresh)
        if text is None:
            stats["files_failed"] += 1
            continue

        file_aliases = _extract_aliases_from_text(text)
        actor_id = _match_actor(filename, file_aliases, actor_index)

        # If no match and auto-create is on, build a skeleton actor and
        # re-index it so subsequent files with the same name will match it
        if not actor_id and auto_create:
            actor_id = _create_skeleton_actor(filename, file_aliases)
            if actor_id:
                stats["files_auto_created"] += 1
                if len(stats["auto_created_examples"]) < 8:
                    stats["auto_created_examples"].append({
                        "file":     filename,
                        "actor_id": actor_id,
                        "aliases":  file_aliases[:5],
                    })
                # Update the in-memory index so subsequent files that share
                # this name don't try to create a duplicate
                actor_index[_norm(actor_id.replace("actor_", ""))] = actor_id

        if not actor_id:
            stats["files_unmatched"] += 1
            if len(stats["unmatched_examples"]) < 8:
                stats["unmatched_examples"].append({
                    "file": filename,
                    "aliases_in_file": file_aliases[:5],
                })
            continue

        if stats["files_auto_created"] == 0 or filename not in [e["file"] for e in stats.get("auto_created_examples", [])]:
            stats["files_matched"] += 1
            if len(stats["match_examples"]) < 8:
                stats["match_examples"].append({
                    "file": filename, "actor_id": actor_id,
                })

        indicators = _parse_trail_file(text)
        # De-dupe within the file
        seen: set[tuple[str, str]] = set()
        unique = []
        for ind in indicators:
            key = (ind["indicator_type"], ind["indicator"])
            if key in seen:
                continue
            seen.add(key)
            unique.append(ind)

        new_for_actor = 0
        with transaction() as conn:
            for ind in unique:
                ioc_type = _TYPE_MAP_FOR_ACTOR_IOCS.get(ind["indicator_type"])
                if ioc_type is None:
                    stats["indicators_skipped"] += 1
                    continue
                value = ind["indicator"]
                row_id = sha256_id(
                    "actor_ioc", actor_id, ioc_type, value, "maltrail",
                )[:32]
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO actor_iocs
                        (id, actor_id, ioc_type, ioc_value, first_seen, last_seen,
                         source, source_ref, confidence)
                    VALUES (?, ?, ?, ?, NULL, ?, 'maltrail', ?, 70)
                    """,
                    (row_id, actor_id, ioc_type, value, ts, ind.get("source_ref")),
                )
                if cur.rowcount > 0:
                    new_for_actor += 1
                stats["indicators_total"] += 1
        stats["indicators_new"] += new_for_actor

    log.info(
        "[maltrail-actors] discovery=%s, %d files: %d matched, %d auto-created, "
        "%d unmatched, %d failed; %d indicators (%d new, %d skipped)",
        stats["discovery_source"], stats["files_discovered"],
        stats["files_matched"], stats["files_auto_created"],
        stats["files_unmatched"], stats["files_failed"],
        stats["indicators_total"], stats["indicators_new"], stats["indicators_skipped"],
    )
    return stats


async def stream_maltrail_for_actors(auto_create: bool = True,
                                     force_refresh: bool = False):
    """Streaming generator for the Maltrail importer.

    Yields per-file progress events so the UI can show "[42/75] apt_sidewinder.txt
    matched → actor_sidewinder · 5,977 indicators".

    Event kinds:
      start    — total file count + discovery source
      file     — one file processed: filename, status (matched/auto_created/
                 unmatched/failed), actor_id, indicator counts
      done     — final aggregate stats
      error    — fatal (e.g. file discovery returned 0)
    """
    files, source = await _list_apt_files()
    if not files:
        yield {
            "kind": "error",
            "error": "No APT files discovered from Maltrail. GitHub may be rate-limiting; wait ~30 min and try again.",
            "discovery_source": source,
        }
        return

    actor_index = _build_actor_index()
    if not actor_index and not auto_create:
        yield {
            "kind": "error",
            "error": "No actors in DB and auto_create disabled. Run MITRE/Malpedia first, or enable auto_create.",
        }
        return

    yield {
        "kind": "start",
        "total_files": len(files),
        "discovery_source": source,
        "force_refresh": force_refresh,
        "auto_create": auto_create,
    }

    aggregate = {
        "files_discovered":      len(files),
        "discovery_source":      source,
        "files_matched":         0,
        "files_auto_created":    0,
        "files_unmatched":       0,
        "files_failed":          0,
        "indicators_total":      0,
        "indicators_new":        0,
        "indicators_skipped":    0,
        "match_examples":        [],
        "auto_created_examples": [],
        "unmatched_examples":    [],
        "ingested_at":           now_iso(),
    }
    ts = now_iso()

    for idx, filename in enumerate(files, start=1):
        text = await _fetch_apt_file(filename, force_refresh=force_refresh)
        if text is None:
            aggregate["files_failed"] += 1
            yield {
                "kind": "file", "index": idx, "total": len(files),
                "filename": filename, "status": "failed",
                "indicators": 0, "indicators_new": 0,
            }
            continue

        file_aliases = _extract_aliases_from_text(text)
        actor_id = _match_actor(filename, file_aliases, actor_index)
        status = "matched"

        if not actor_id and auto_create:
            actor_id = _create_skeleton_actor(filename, file_aliases)
            if actor_id:
                aggregate["files_auto_created"] += 1
                status = "auto_created"
                if len(aggregate["auto_created_examples"]) < 8:
                    aggregate["auto_created_examples"].append({
                        "file": filename, "actor_id": actor_id,
                        "aliases": file_aliases[:5],
                    })
                actor_index[_norm(actor_id.replace("actor_", ""))] = actor_id

        if not actor_id:
            aggregate["files_unmatched"] += 1
            if len(aggregate["unmatched_examples"]) < 8:
                aggregate["unmatched_examples"].append({
                    "file": filename, "aliases_in_file": file_aliases[:5],
                })
            yield {
                "kind": "file", "index": idx, "total": len(files),
                "filename": filename, "status": "unmatched",
                "indicators": 0, "indicators_new": 0,
            }
            continue

        if status == "matched":
            aggregate["files_matched"] += 1
            if len(aggregate["match_examples"]) < 8:
                aggregate["match_examples"].append({
                    "file": filename, "actor_id": actor_id,
                })

        indicators = _parse_trail_file(text)
        seen: set[tuple[str, str]] = set()
        unique = []
        for ind in indicators:
            key = (ind["indicator_type"], ind["indicator"])
            if key in seen:
                continue
            seen.add(key)
            unique.append(ind)

        new_for_actor = 0
        file_total = 0
        with transaction() as conn:
            for ind in unique:
                ioc_type = _TYPE_MAP_FOR_ACTOR_IOCS.get(ind["indicator_type"])
                if ioc_type is None:
                    aggregate["indicators_skipped"] += 1
                    continue
                value = ind["indicator"]
                row_id = sha256_id(
                    "actor_ioc", actor_id, ioc_type, value, "maltrail",
                )[:32]
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO actor_iocs
                        (id, actor_id, ioc_type, ioc_value, first_seen, last_seen,
                         source, source_ref, confidence)
                    VALUES (?, ?, ?, ?, NULL, ?, 'maltrail', ?, 70)
                    """,
                    (row_id, actor_id, ioc_type, value, ts, ind.get("source_ref")),
                )
                if cur.rowcount > 0:
                    new_for_actor += 1
                file_total += 1

        aggregate["indicators_total"] += file_total
        aggregate["indicators_new"] += new_for_actor

        yield {
            "kind": "file", "index": idx, "total": len(files),
            "filename": filename, "status": status,
            "actor_id": actor_id,
            "indicators": file_total, "indicators_new": new_for_actor,
        }

    yield {"kind": "done", **aggregate}

