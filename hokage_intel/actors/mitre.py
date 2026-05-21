"""
MITRE ATT&CK threat-actor importer.

Downloads the Enterprise ATT&CK STIX bundle once, extracts every
intrusion-set object (= threat group) plus their associated malware
and tool references, and writes to the threat_actors table.

Total bundle is ~30MB. We cache the raw JSON in data/cache/ so refresh
is fast on subsequent runs.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path

from ..config import DATA_DIR
from ..db import get_db, transaction
from ..utils.http import http_get
from ..utils.timing import now_iso

log = logging.getLogger(__name__)


_MITRE_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/"
    "enterprise-attack/enterprise-attack.json"
)
_CACHE_PATH = DATA_DIR / "cache" / "mitre-attack.json"


def _ensure_cache_dir():
    _CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)


async def _download() -> dict | None:
    """Download the MITRE STIX bundle, cache to disk."""
    _ensure_cache_dir()
    log.info("Downloading MITRE ATT&CK bundle (~30MB)...")
    resp = await http_get(
        "mitre_attack", _MITRE_URL, timeout=120.0,
        headers={"User-Agent": "Hokage-Intel"},
    )
    if resp is None:
        log.warning("MITRE download timed out")
        return None
    if resp.status_code != 200:
        log.warning("MITRE download failed: HTTP %s", resp.status_code)
        return None
    try:
        bundle = resp.json()
    except Exception as e:
        log.warning("MITRE JSON parse failed: %s", e)
        return None
    try:
        _CACHE_PATH.write_text(json.dumps(bundle))
    except Exception as e:
        log.warning("MITRE cache write failed: %s (continuing in-memory)", e)
    return bundle


def _load_cached() -> dict | None:
    if not _CACHE_PATH.exists():
        return None
    try:
        return json.loads(_CACHE_PATH.read_text())
    except Exception:
        return None


def _normalize_group(obj: dict, software_index: dict[str, dict]) -> dict | None:
    """Turn a STIX intrusion-set object into our threat_actor row."""
    if obj.get("type") != "intrusion-set":
        return None
    if obj.get("revoked") or obj.get("x_mitre_deprecated"):
        return None

    name = obj.get("name") or ""
    if not name:
        return None

    aliases = obj.get("aliases") or []
    # MITRE always lists the canonical name as alias[0] — strip duplicates
    aliases = [a for a in aliases if a and a != name]

    description = (obj.get("description") or "").strip()
    motivation = obj.get("primary_motivation") or ""
    secondary_motivations = obj.get("secondary_motivations") or []
    if motivation and secondary_motivations:
        motivation = motivation + " (also: " + ", ".join(secondary_motivations) + ")"

    # External refs — keep MITRE ID and any links
    external_refs = []
    mitre_id = ""
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "mitre-attack":
            mitre_id = ref.get("external_id") or ""
        external_refs.append({
            "source": ref.get("source_name"),
            "url": ref.get("url"),
            "external_id": ref.get("external_id"),
            "description": ref.get("description"),
        })

    # actor_id is "actor_<MITRE-ID>" so it's stable across re-runs
    actor_id = f"actor_{mitre_id}" if mitre_id else f"actor_{obj.get('id', '')[:24]}"

    return {
        "id": actor_id,
        "name": name,
        "aliases": aliases,
        "origin_country": "",
        "suspected_origin": "",
        "motivation": motivation,
        "first_seen": obj.get("created", "")[:10] if obj.get("created") else "",
        "last_seen": obj.get("modified", "")[:10] if obj.get("modified") else "",
        "target_sectors": [],
        "target_countries": [],
        "ttps": [],          # filled in below from relationships
        "software": [],      # filled in below from relationships
        "description": description,
        "external_refs": external_refs,
        "source_dataset": "mitre-attack",
    }


async def import_mitre(force: bool = False) -> dict:
    """Pull MITRE ATT&CK groups into threat_actors table.

    Returns stats dict.
    """
    bundle = None
    if not force:
        bundle = _load_cached()
    if bundle is None:
        bundle = await _download()
    if bundle is None:
        return {"ok": False, "error": "Could not download or load MITRE bundle."}

    objs = bundle.get("objects") or []
    log.info("Loaded MITRE bundle: %d objects", len(objs))

    # Index software (malware + tool) so we can attach tool names to groups
    software_index: dict[str, dict] = {}
    technique_index: dict[str, dict] = {}
    for o in objs:
        oid = o.get("id")
        if not oid:
            continue
        if o.get("type") in ("malware", "tool"):
            software_index[oid] = {
                "name": o.get("name"),
                "type": o.get("type"),
                "labels": o.get("labels") or [],
            }
        elif o.get("type") == "attack-pattern":
            mitre_id = ""
            for ref in o.get("external_references") or []:
                if ref.get("source_name") == "mitre-attack":
                    mitre_id = ref.get("external_id") or ""
                    break
            if mitre_id:
                technique_index[oid] = {
                    "id": mitre_id,
                    "name": o.get("name"),
                }

    # Build group records
    groups: dict[str, dict] = {}
    for o in objs:
        rec = _normalize_group(o, software_index)
        if rec:
            groups[o.get("id")] = rec  # key is STIX id for relationship matching

    log.info("Found %d active intrusion-set groups", len(groups))

    # Walk relationships: group -> uses -> {malware, tool, attack-pattern}
    for o in objs:
        if o.get("type") != "relationship":
            continue
        if o.get("relationship_type") != "uses":
            continue
        src = o.get("source_ref")
        tgt = o.get("target_ref")
        if not src or src not in groups:
            continue
        if tgt in software_index:
            sw = software_index[tgt]
            if sw["name"] not in groups[src]["software"]:
                groups[src]["software"].append(sw["name"])
        elif tgt in technique_index:
            tech = technique_index[tgt]
            entry = f'{tech["id"]}: {tech["name"]}'
            if entry not in groups[src]["ttps"]:
                groups[src]["ttps"].append(entry)

    # Persist
    ts = now_iso()
    inserted = 0
    updated = 0
    with transaction() as conn:
        for stix_id, rec in groups.items():
            row = conn.execute(
                "SELECT 1 FROM threat_actors WHERE id = ?", (rec["id"],)
            ).fetchone()
            if row:
                conn.execute(
                    """
                    UPDATE threat_actors SET
                      name = ?, aliases = ?, motivation = ?,
                      first_seen = ?, last_seen = ?, ttps = ?, software = ?,
                      description = ?, external_refs = ?, updated_at = ?
                     WHERE id = ?
                    """,
                    (
                        rec["name"],
                        json.dumps(rec["aliases"]),
                        rec["motivation"],
                        rec["first_seen"], rec["last_seen"],
                        json.dumps(rec["ttps"]),
                        json.dumps(rec["software"]),
                        rec["description"],
                        json.dumps(rec["external_refs"]),
                        ts,
                        rec["id"],
                    ),
                )
                updated += 1
            else:
                conn.execute(
                    """
                    INSERT INTO threat_actors
                      (id, name, aliases, origin_country, suspected_origin,
                       motivation, first_seen, last_seen, target_sectors,
                       target_countries, ttps, software, description,
                       external_refs, source_dataset, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rec["id"], rec["name"], json.dumps(rec["aliases"]),
                        rec["origin_country"], rec["suspected_origin"],
                        rec["motivation"], rec["first_seen"], rec["last_seen"],
                        json.dumps(rec["target_sectors"]),
                        json.dumps(rec["target_countries"]),
                        json.dumps(rec["ttps"]),
                        json.dumps(rec["software"]),
                        rec["description"],
                        json.dumps(rec["external_refs"]),
                        "mitre-attack",
                        ts,
                    ),
                )
                inserted += 1

    log.info("MITRE import done: %d new, %d updated", inserted, updated)
    return {
        "ok": True,
        "inserted": inserted,
        "updated": updated,
        "total_in_db": inserted + updated,
        "imported_at": ts,
    }
