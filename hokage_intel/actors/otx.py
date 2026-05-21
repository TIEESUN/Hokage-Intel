"""
OTX (AlienVault) actor IOC importer.

For every actor in our database, query OTX's pulse search API by actor name
+ aliases. Each matching pulse contributes IOCs to actor_iocs.

Requires an OTX API key (we already have one configured if the user added
it for enrichment). If no key is configured, this gracefully no-ops.

This is what makes the Actor Linker (extras tool) actually work: it needs
real IOC <-> actor associations to surface attribution suggestions.
"""
from __future__ import annotations

import asyncio
import json
import logging

from ..db import get_db, transaction
from ..utils.http import http_get
from ..utils.keys import get_key
from ..utils.timing import now_iso, sha256_id

log = logging.getLogger(__name__)


_OTX_BASE = "https://otx.alienvault.com/api/v1"


# OTX indicator type -> our IOC type
_TYPE_MAP = {
    "IPv4":      "ip",
    "IPv6":      "ipv6",
    "domain":    "domain",
    "hostname":  "domain",
    "URL":       "url",
    "FileHash-MD5":    "md5",
    "FileHash-SHA1":   "sha1",
    "FileHash-SHA256": "sha256",
    "CVE":       "cve",
    "email":     "email",
}


async def _search_pulses(query: str, api_key: str, page_limit: int = 2) -> list[dict]:
    """Search OTX pulses by query. Returns up to page_limit pages of results."""
    pulses: list[dict] = []
    for page in range(1, page_limit + 1):
        resp = await http_get(
            "alienvault_otx",
            f"{_OTX_BASE}/search/pulses",
            headers={"X-OTX-API-KEY": api_key},
            params={"q": query, "page": str(page), "limit": "20"},
        )
        if resp is None or resp.status_code != 200:
            break
        try:
            data = resp.json()
        except Exception:
            break
        results = data.get("results") or []
        if not results:
            break
        pulses.extend(results)
        if not data.get("next"):
            break
    return pulses


async def _pull_pulse_iocs(pulse_id: str, api_key: str) -> list[dict]:
    """Get all indicators for a pulse."""
    resp = await http_get(
        "alienvault_otx",
        f"{_OTX_BASE}/pulses/{pulse_id}/indicators",
        headers={"X-OTX-API-KEY": api_key},
        params={"limit": "500"},
    )
    if resp is None or resp.status_code != 200:
        return []
    try:
        data = resp.json()
    except Exception:
        return []
    return data.get("results") or []


async def import_otx_iocs_for_actor(actor_id: str, names: list[str], api_key: str) -> dict:
    """For one actor, pull pulses matching its names and insert IOCs."""
    seen_ioc_keys: set[tuple[str, str]] = set()
    insert_count = 0
    pulse_count = 0
    ts = now_iso()

    # Collect pulses across aliases. Cap at 2 alias queries (was 5) — OTX
    # search returns up to 20 pulses per page already, so this is plenty.
    # The combined response time of 5 queries was the main reason a single
    # actor could run 30+ seconds and the whole job time out.
    all_pulses: dict[str, dict] = {}
    for name in names[:2]:
        pulses = await _search_pulses(name, api_key, page_limit=1)
        for p in pulses:
            pid = p.get("id")
            if pid and pid not in all_pulses:
                # Heuristic filter: pulse name or adversary or tags should mention the actor
                hay = " ".join([
                    p.get("name") or "",
                    p.get("adversary") or "",
                    " ".join(p.get("tags") or []),
                ]).lower()
                if any(n.lower() in hay for n in names):
                    all_pulses[pid] = p

    # Cap to 15 most-recent pulses per actor (was unlimited). Indicator
    # fetches are the costliest step; an actor with 30+ matched pulses
    # was the worst-case hang.
    if len(all_pulses) > 15:
        # Sort by modified date desc (newest first) and keep the top 15
        sorted_items = sorted(
            all_pulses.items(),
            key=lambda kv: kv[1].get("modified") or kv[1].get("created") or "",
            reverse=True,
        )
        all_pulses = dict(sorted_items[:15])

    pulse_count = len(all_pulses)
    if not pulse_count:
        return {"actor_id": actor_id, "pulses": 0, "iocs": 0}

    # Pull indicators — bump concurrency to 5 since we capped the total work
    sem = asyncio.Semaphore(5)

    async def _bounded(pid):
        async with sem:
            return await _pull_pulse_iocs(pid, api_key)

    indicator_lists = await asyncio.gather(*[_bounded(pid) for pid in all_pulses.keys()])

    with transaction() as conn:
        for pid, indicators in zip(all_pulses.keys(), indicator_lists):
            pulse = all_pulses[pid]
            source_label = f"OTX:{pulse.get('name', pid)[:80]}"
            modified = pulse.get("modified") or ts
            created = pulse.get("created") or ts

            for ind in indicators:
                otx_type = ind.get("type")
                ioc_type = _TYPE_MAP.get(otx_type)
                value = (ind.get("indicator") or "").strip()
                if not ioc_type or not value:
                    continue
                if (ioc_type, value) in seen_ioc_keys:
                    continue
                seen_ioc_keys.add((ioc_type, value))

                # CVE indicators: also create a row in cves + a cve_actors link.
                # OTX pulses tag both adversaries and CVEs together — this is
                # high-confidence evidence of an actor exploiting a CVE.
                if ioc_type == "cve":
                    cve_id = value.upper()
                    # Defensive: only accept the canonical format
                    if cve_id.startswith("CVE-"):
                        conn.execute(
                            """INSERT OR IGNORE INTO cves
                               (cve_id, description, published, last_modified,
                                cvss3_score, cvss3_severity, cvss3_vector,
                                cwe_ids, vendors, products,
                                kev, kev_added, kev_due_date, kev_ransomware,
                                references_json, sources, enriched,
                                first_seen_local, updated_at)
                               VALUES (?, NULL, NULL, NULL, NULL, NULL, NULL,
                                       '[]', '[]', '[]', 0, NULL, NULL, 0,
                                       '[]', '[\"otx\"]', 0, ?, ?)""",
                            (cve_id, ts, ts),
                        )
                        conn.execute(
                            """INSERT OR IGNORE INTO cve_actors
                               (cve_id, actor_id, source, source_ref,
                                confidence, created_at)
                               VALUES (?, ?, 'otx', ?, 70, ?)""",
                            (cve_id, actor_id,
                             f"https://otx.alienvault.com/pulse/{pid}",
                             ts),
                        )
                    # Don't also insert into actor_iocs — CVE-IDs aren't IOCs
                    # in the host/file sense. Skip the normal insert below.
                    continue

                row_id = sha256_id("aioc", actor_id, ioc_type, value)[:32]
                conn.execute(
                    """
                    INSERT INTO actor_iocs
                      (id, actor_id, ioc_type, ioc_value, first_seen, last_seen,
                       source, confidence)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(actor_id, ioc_type, ioc_value) DO UPDATE SET
                      last_seen = excluded.last_seen,
                      source = excluded.source
                    """,
                    (row_id, actor_id, ioc_type, value, created, modified,
                     source_label, 60),
                )
                insert_count += 1

    return {"actor_id": actor_id, "pulses": pulse_count, "iocs": insert_count}


async def import_otx_iocs(max_actors: int = 10) -> dict:
    """Non-streaming import — kept for the old POST endpoint. Drains the
    streaming generator into a single dict response.

    Note: with the SSE-based streaming endpoint now wired into the UI, the
    typical user path is /api/actors/import/otx-iocs/stream which doesn't
    block the browser for minutes.
    """
    out = {
        "ok":                True,
        "actors_processed":  0,
        "total_iocs":        0,
        "total_pulses":      0,
        "per_actor":         [],
        "errors":            [],
    }
    async for evt in stream_otx_iocs(max_actors=max_actors):
        if evt["kind"] == "error":
            return {"ok": False, **{k: v for k, v in evt.items() if k != "kind"}}
        if evt["kind"] == "done":
            out.update({k: v for k, v in evt.items() if k != "kind"})
    return out


async def stream_otx_iocs(max_actors: int = 10):
    """Async generator that yields per-actor progress events.

    Used by the SSE endpoint so the UI can show real-time progress on what
    is otherwise a many-minute import (one HTTP request to OTX per actor x
    per alias x per pulse). The old non-streaming version would consistently
    hit the browser's "network error: attempting to fetch the resource"
    timeout when run for the default 30 actors.

    Each yielded dict has a `kind`:
      'start':    overall job kickoff
      'actor':    per-actor stats (after each actor finishes)
      'error':    fatal — no key / no actors / etc.
      'done':     job complete with totals
    """
    import asyncio  # local import — keep top-level imports clean
    api_key = get_key("alienvault_otx")
    if not api_key:
        yield {
            "kind": "error",
            "error": "AlienVault OTX API key required. Add one in Settings → Enrichment keys.",
            "needs_key": True,
        }
        return

    conn = get_db()
    # Pick actors by fairness queue:
    #   1) Actors that have NEVER been attempted come first (last_otx_attempt_at IS NULL)
    #   2) Then actors with the fewest existing OTX IOCs (otx_cnt ASC)
    #   3) Then actors not attempted for the longest (last_otx_attempt_at ASC)
    # Without (3), actors that consistently time out would sit at the front
    # of the queue forever because their otx_cnt stays at 0, starving actors
    # that haven't been tried yet.
    rows = conn.execute(
        """
        SELECT a.id, a.name, a.aliases,
               COALESCE(ai.cnt, 0) AS otx_cnt,
               a.last_otx_attempt_at AS last_attempt
          FROM threat_actors a
          LEFT JOIN (
            SELECT actor_id, COUNT(*) AS cnt
              FROM actor_iocs
             WHERE LOWER(COALESCE(source, '')) LIKE 'otx%'
                OR LOWER(COALESCE(source, '')) LIKE 'alienvault%'
             GROUP BY actor_id
          ) ai ON ai.actor_id = a.id
         ORDER BY
            (a.last_otx_attempt_at IS NULL) DESC,
            otx_cnt ASC,
            a.last_otx_attempt_at ASC,
            a.name ASC
         LIMIT ?
        """,
        (max_actors,),
    ).fetchall()
    if not rows:
        yield {"kind": "error", "error": "No actors in database. Import MITRE first."}
        return

    yield {
        "kind": "start",
        "total_actors": len(rows),
        "note": "OTX rate-limits aggressively. Actors that have never been attempted come first; then by fewest existing OTX IOCs; then by oldest attempt. Re-run to process new actors.",
    }

    total_iocs = 0
    total_pulses = 0
    per_actor: list[dict] = []
    errors: list[dict] = []

    for idx, r in enumerate(rows, start=1):
        names = [r["name"]]
        try:
            for a in json.loads(r["aliases"]) if r["aliases"] else []:
                names.append(a)
        except Exception:
            pass

        # Mark attempt timestamp BEFORE the work begins so even if a worker
        # crashes, the queue rotates fairly on the next batch.
        attempt_ts = now_iso()
        try:
            with transaction() as txc:
                txc.execute(
                    "UPDATE threat_actors SET last_otx_attempt_at = ? WHERE id = ?",
                    (attempt_ts, r["id"]),
                )
        except Exception:
            pass  # column may not exist on very old DBs — don't block

        try:
            # Per-actor timeout — bail after 60s on a single actor so a
            # rate-limited or stuck request doesn't block the whole job
            stat = await asyncio.wait_for(
                import_otx_iocs_for_actor(r["id"], names, api_key),
                timeout=60.0,
            )
            per_actor.append({"name": r["name"], **stat})
            total_iocs   += stat.get("iocs", 0)
            total_pulses += stat.get("pulses", 0)
            yield {
                "kind":          "actor",
                "index":         idx,
                "total":         len(rows),
                "actor_id":      r["id"],
                "actor_name":    r["name"],
                "pulses":        stat.get("pulses", 0),
                "iocs":          stat.get("iocs", 0),
                "running_total_iocs": total_iocs,
            }
        except asyncio.TimeoutError:
            err_msg = "timeout after 60s"
            log.warning("OTX import timed out for %s", r["name"])
            errors.append({"actor": r["name"], "error": err_msg})
            yield {
                "kind":       "actor",
                "index":      idx,
                "total":      len(rows),
                "actor_id":   r["id"],
                "actor_name": r["name"],
                "error":      err_msg,
            }
        except Exception as e:
            log.warning("OTX import failed for %s: %s", r["name"], e)
            errors.append({"actor": r["name"], "error": str(e)})
            yield {
                "kind":       "actor",
                "index":      idx,
                "total":      len(rows),
                "actor_id":   r["id"],
                "actor_name": r["name"],
                "error":      str(e),
            }

    yield {
        "kind":             "done",
        "actors_processed": len(per_actor),
        "total_iocs":       total_iocs,
        "total_pulses":     total_pulses,
        "errors":           errors,
        "per_actor":        per_actor,
    }
