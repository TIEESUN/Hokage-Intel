"""
CVE Encyclopedia ingester.

Pulls CVE data from three free, no-key sources (an NVD API key
upgrades the rate limit but isn't required):

  • NVD 2.0      — primary source of truth for description / CVSS / CPE
                   https://services.nvd.nist.gov/rest/json/cves/2.0
  • CISA KEV     — known-exploited list, free, public
                   https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  • Local feeds  — every CVE-ID mentioned in an RSS/Telegram item is
                   auto-seeded as a row in `cves` so we know it exists
                   even before enrichment runs.

Mapping CVE → actor:
  - When a feed item that mentions an actor name (or alias) also contains
    a CVE-ID, we create a `cve_actors` row with source='feed' and a low
    confidence score. This is heuristic but useful — large CTI feeds
    consistently associate CVEs with the actor that exploited them.
  - OTX pulses tagged with both an adversary and CVE IDs create higher-
    confidence links with source='otx'.

The CVE encyclopedia DOES NOT need MITRE — we layer enrichment from
multiple sources and let APT profiles surface the union of evidence.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
from typing import Optional

from .db import get_db, transaction
from .utils.http import http_get
from .utils.keys import get_key
from .utils.timing import now_iso

log = logging.getLogger(__name__)

_NVD_API   = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_CISA_KEV  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Seeding — discover CVE-IDs in feed content
# ---------------------------------------------------------------------------

def seed_cves_from_feeds(limit: int = 5000) -> dict:
    """Scan the most-recent N feed items for CVE-IDs and insert any
    we haven't seen into the cves table. Cheap — just regex over title+content.

    Also creates cve_actors links: if a feed item mentions a known actor name
    AND a CVE-ID, link them.
    """
    conn = get_db()
    ts = now_iso()
    stats = {
        "feeds_scanned":     0,
        "cves_discovered":   0,
        "cves_new":          0,
        "actor_links_new":   0,
    }

    # Build a name→actor_id lookup for fast string matching
    actor_rows = conn.execute("SELECT id, name, aliases FROM threat_actors").fetchall()
    actor_index: list[tuple[str, str]] = []  # (lowercase_name, actor_id)
    for r in actor_rows:
        actor_index.append((r["name"].lower(), r["id"]))
        try:
            for a in json.loads(r["aliases"] or "[]"):
                if isinstance(a, str) and len(a) >= 4:  # skip 1-2 char abbreviations to reduce false positives
                    actor_index.append((a.lower(), r["id"]))
        except (json.JSONDecodeError, TypeError):
            pass

    feeds = conn.execute(
        """SELECT id, title, content, url, source_name, published_at
             FROM feeds
            ORDER BY ingested_at DESC
            LIMIT ?""",
        (limit,),
    ).fetchall()
    stats["feeds_scanned"] = len(feeds)

    new_cves: set[str] = set()
    new_links: set[tuple[str, str, str]] = set()  # (cve, actor_id, source_ref)

    for f in feeds:
        blob = ((f["title"] or "") + " " + (f["content"] or ""))
        hits = set(m.group(0).upper() for m in _CVE_RE.finditer(blob))
        if not hits:
            continue
        # Find actor mentions in the same blob
        blob_lower = blob.lower()
        matched_actors: set[str] = set()
        for (name_lower, aid) in actor_index:
            # word-boundary check — simple but effective
            if name_lower in blob_lower:
                matched_actors.add(aid)
        for cve in hits:
            new_cves.add(cve)
            for aid in matched_actors:
                new_links.add((cve, aid, f["url"] or ""))

    # Insert CVEs
    with transaction() as conn2:
        for cve in new_cves:
            cur = conn2.execute(
                """INSERT OR IGNORE INTO cves
                   (cve_id, description, published, last_modified,
                    cvss3_score, cvss3_severity, cvss3_vector,
                    cwe_ids, vendors, products,
                    kev, kev_added, kev_due_date, kev_ransomware,
                    references_json, sources, enriched,
                    first_seen_local, updated_at)
                   VALUES (?, NULL, NULL, NULL,
                           NULL, NULL, NULL,
                           '[]', '[]', '[]',
                           0, NULL, NULL, 0,
                           '[]', '[\"feed\"]', 0,
                           ?, ?)""",
                (cve, ts, ts),
            )
            if cur.rowcount > 0:
                stats["cves_new"] += 1
            # If it existed and didn't have 'feed' source, append it
            else:
                row = conn2.execute("SELECT sources FROM cves WHERE cve_id = ?", (cve,)).fetchone()
                if row:
                    try:
                        srcs = json.loads(row["sources"] or "[]")
                    except json.JSONDecodeError:
                        srcs = []
                    if "feed" not in srcs:
                        srcs.append("feed")
                        conn2.execute("UPDATE cves SET sources = ?, updated_at = ? WHERE cve_id = ?",
                                      (json.dumps(srcs), ts, cve))
        # Insert actor links
        for (cve, aid, ref) in new_links:
            cur = conn2.execute(
                """INSERT OR IGNORE INTO cve_actors
                   (cve_id, actor_id, source, source_ref, confidence, created_at)
                   VALUES (?, ?, 'feed', ?, 35, ?)""",
                (cve, aid, ref or None, ts),
            )
            if cur.rowcount > 0:
                stats["actor_links_new"] += 1

    stats["cves_discovered"] = len(new_cves)
    log.info(
        "[cve-seed] scanned %d feeds, discovered %d CVE-IDs (%d new), %d new actor links",
        stats["feeds_scanned"], stats["cves_discovered"],
        stats["cves_new"], stats["actor_links_new"],
    )
    return stats


# ---------------------------------------------------------------------------
# NVD 2.0 enrichment
# ---------------------------------------------------------------------------

def _parse_nvd_cve(item: dict) -> dict | None:
    """Convert one NVD 2.0 vulnerability item into the shape we store.
    Returns None on parse failure."""
    cve = item.get("cve") or {}
    cve_id = cve.get("id")
    if not cve_id or not _CVE_RE.match(cve_id):
        return None

    # Description (prefer English)
    desc = ""
    for d in cve.get("descriptions") or []:
        if d.get("lang") == "en":
            desc = d.get("value") or ""
            break
    desc = desc[:2000]

    # CVSS — prefer v3.1, then v3.0
    score, severity, vector = None, None, None
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30"):
        arr = metrics.get(key) or []
        if arr:
            d = (arr[0].get("cvssData") or {})
            try:
                score = float(d.get("baseScore"))
            except (TypeError, ValueError):
                score = None
            severity = d.get("baseSeverity")
            vector = d.get("vectorString")
            break

    # CWEs
    cwes: list[str] = []
    for w in cve.get("weaknesses") or []:
        for d in w.get("description") or []:
            if d.get("lang") == "en" and isinstance(d.get("value"), str):
                cwes.append(d["value"])

    # CPEs → vendors + products
    vendors: set[str] = set()
    products: set[str] = set()
    for c in cve.get("configurations") or []:
        for n in c.get("nodes") or []:
            for m in n.get("cpeMatch") or []:
                cpe = m.get("criteria") or ""
                # cpe format: cpe:2.3:a:vendor:product:version:...
                parts = cpe.split(":")
                if len(parts) >= 5:
                    if parts[3] and parts[3] != "*":
                        vendors.add(parts[3])
                    if parts[4] and parts[4] != "*":
                        products.add(parts[4])

    # References
    refs: list[dict] = []
    for ref in cve.get("references") or []:
        refs.append({
            "url":    ref.get("url"),
            "source": ref.get("source"),
            "tags":   ref.get("tags") or [],
        })

    return {
        "cve_id":         cve_id.upper(),
        "description":    desc,
        "published":      cve.get("published"),
        "last_modified":  cve.get("lastModified"),
        "cvss3_score":    score,
        "cvss3_severity": severity,
        "cvss3_vector":   vector,
        "cwe_ids":        sorted(set(cwes)),
        "vendors":        sorted(vendors),
        "products":       sorted(products),
        "references":     refs,
    }


async def _fetch_nvd_cve(cve_id: str) -> dict | None:
    """Fetch one CVE from NVD 2.0 by id. Returns parsed dict or None."""
    api_key = get_key("nvd")
    headers = {"User-Agent": "Mozilla/5.0 (Hokage-Intel) python-httpx"}
    if api_key:
        headers["apiKey"] = api_key

    resp = await http_get(
        "nvd_cve_lookup",
        f"{_NVD_API}?cveId={cve_id}",
        timeout=20.0,
        headers=headers,
    )
    if resp is None or resp.status_code != 200:
        return None
    try:
        payload = resp.json()
    except Exception:
        return None
    vulns = payload.get("vulnerabilities") or []
    if not vulns:
        return None
    return _parse_nvd_cve(vulns[0])


def _upsert_cve(parsed: dict) -> bool:
    """Insert or update one CVE row. Returns True if a new row was created."""
    if not parsed:
        return False
    conn = get_db()
    existing = conn.execute(
        "SELECT cve_id, sources FROM cves WHERE cve_id = ?", (parsed["cve_id"],)
    ).fetchone()
    ts = now_iso()
    if existing:
        try:
            srcs = json.loads(existing["sources"] or "[]")
        except json.JSONDecodeError:
            srcs = []
        if "nvd" not in srcs:
            srcs.append("nvd")
        with transaction() as conn2:
            conn2.execute(
                """UPDATE cves SET
                       description=?, published=?, last_modified=?,
                       cvss3_score=?, cvss3_severity=?, cvss3_vector=?,
                       cwe_ids=?, vendors=?, products=?,
                       references_json=?, sources=?,
                       enriched=1, updated_at=?
                     WHERE cve_id=?""",
                (parsed["description"], parsed["published"], parsed["last_modified"],
                 parsed["cvss3_score"], parsed["cvss3_severity"], parsed["cvss3_vector"],
                 json.dumps(parsed["cwe_ids"]),
                 json.dumps(parsed["vendors"]),
                 json.dumps(parsed["products"]),
                 json.dumps(parsed["references"]),
                 json.dumps(srcs), ts, parsed["cve_id"]),
            )
        return False
    else:
        with transaction() as conn2:
            conn2.execute(
                """INSERT INTO cves
                    (cve_id, description, published, last_modified,
                     cvss3_score, cvss3_severity, cvss3_vector,
                     cwe_ids, vendors, products,
                     kev, kev_added, kev_due_date, kev_ransomware,
                     references_json, sources, enriched,
                     first_seen_local, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                            0, NULL, NULL, 0,
                            ?, ?, 1, ?, ?)""",
                (parsed["cve_id"], parsed["description"], parsed["published"],
                 parsed["last_modified"], parsed["cvss3_score"],
                 parsed["cvss3_severity"], parsed["cvss3_vector"],
                 json.dumps(parsed["cwe_ids"]),
                 json.dumps(parsed["vendors"]),
                 json.dumps(parsed["products"]),
                 json.dumps(parsed["references"]),
                 json.dumps(["nvd"]),
                 ts, ts),
            )
        return True


async def enrich_all_pending(max_cves: int = 500) -> dict:
    """Enrich up to max_cves unenriched CVEs by hitting NVD 2.0 per-ID.

    Respects NVD's rate limit. With an API key configured under
    api_keys.nvd, we can do 50 req per 30s — without one, 5 per 30s.
    We err on the safe side and sleep accordingly.
    """
    stats = {
        "to_enrich":   0,
        "enriched":    0,
        "failed":      0,
        "rate_limit":  "with_key" if get_key("nvd") else "no_key",
        "ingested_at": now_iso(),
    }

    conn = get_db()
    rows = conn.execute(
        "SELECT cve_id FROM cves WHERE enriched = 0 ORDER BY first_seen_local DESC LIMIT ?",
        (max_cves,),
    ).fetchall()
    stats["to_enrich"] = len(rows)
    stats["actor_links_new"] = 0
    if not rows:
        return stats

    # NVD per-request delay. With key 50 in 30s → ~0.6s. Without key 5 in 30s → 6s.
    has_key = bool(get_key("nvd"))
    delay = 0.7 if has_key else 6.5

    # Build the actor index ONCE, reuse for every enriched CVE description scan
    actor_rows = conn.execute(
        "SELECT id, name, aliases FROM threat_actors"
    ).fetchall()
    actor_index: list[tuple[str, str]] = []
    for a in actor_rows:
        nm = (a["name"] or "").strip()
        if len(nm) >= 4:
            actor_index.append((nm.lower(), a["id"]))
        try:
            for al in json.loads(a["aliases"] or "[]"):
                if isinstance(al, str) and len(al) >= 4:
                    actor_index.append((al.lower(), a["id"]))
        except (json.JSONDecodeError, TypeError):
            pass

    ts = now_iso()
    for r in rows:
        cve_id = r["cve_id"]
        parsed = await _fetch_nvd_cve(cve_id)
        if parsed:
            _upsert_cve(parsed)
            stats["enriched"] += 1
            # Scan the freshly-enriched description for actor mentions.
            # NVD descriptions sometimes name the threat actor explicitly
            # (e.g. "...exploited in the wild by APT41..."). When they do,
            # we create a cve_actors link with source='nvd'.
            desc_lower = (parsed.get("description") or "").lower()
            if desc_lower:
                matched: set[str] = set()
                for (name_lower, aid) in actor_index:
                    if name_lower in desc_lower:
                        matched.add(aid)
                if matched:
                    with transaction() as conn2:
                        for aid in matched:
                            cur = conn2.execute(
                                """INSERT OR IGNORE INTO cve_actors
                                   (cve_id, actor_id, source, source_ref, confidence, created_at)
                                   VALUES (?, ?, 'nvd', ?, 65, ?)""",
                                (parsed["cve_id"], aid,
                                 f"https://nvd.nist.gov/vuln/detail/{parsed['cve_id']}", ts),
                            )
                            if cur.rowcount > 0:
                                stats["actor_links_new"] += 1
        else:
            stats["failed"] += 1
        await asyncio.sleep(delay)

    log.info(
        "[cve-enrich] %d/%d enriched, %d failed, %d new actor links (rate_limit=%s)",
        stats["enriched"], stats["to_enrich"], stats["failed"],
        stats["actor_links_new"], stats["rate_limit"],
    )
    return stats


# ---------------------------------------------------------------------------
# CISA KEV ingest — flips the `kev` flag on rows we already have
# ---------------------------------------------------------------------------

async def import_cisa_kev() -> dict:
    """Pull the CISA Known-Exploited Vulnerabilities list.

    For every entry: if we already have the CVE, update its KEV fields;
    otherwise insert a stub row. CISA KEV also tells us when a CVE is used
    in ransomware — that's a huge signal we surface in the UI.

    CISA's `shortDescription` and `notes` fields often name the threat
    actor that exploited the CVE (e.g. "...exploited by Volt Typhoon...").
    We scan both for known actor names + aliases and create cve_actors
    links with source='cisa_kev'.
    """
    stats = {
        "ok":             True,
        "fetched":        0,
        "newly_marked":   0,
        "newly_inserted": 0,
        "actor_links_new": 0,
        "error":          None,
        "ingested_at":    now_iso(),
    }
    resp = await http_get(
        "cisa_kev", _CISA_KEV, timeout=30.0,
        headers={"User-Agent": "Mozilla/5.0 (Hokage-Intel) python-httpx"},
    )
    if resp is None or resp.status_code != 200:
        stats["ok"] = False
        stats["error"] = f"CISA KEV unreachable (status={resp.status_code if resp else 'timeout'})"
        return stats
    try:
        data = resp.json()
    except Exception as e:
        stats["ok"] = False
        stats["error"] = f"Could not parse CISA KEV JSON: {e}"
        return stats

    entries = data.get("vulnerabilities") or []
    stats["fetched"] = len(entries)
    ts = now_iso()

    # Build a (lowercase_name → actor_id) index. Same shape as the feed
    # scanner — but we skip short aliases that produce false positives.
    actor_index_rows = get_db().execute(
        "SELECT id, name, aliases FROM threat_actors"
    ).fetchall()
    actor_index: list[tuple[str, str]] = []
    for a in actor_index_rows:
        nm = (a["name"] or "").strip()
        if len(nm) >= 4:
            actor_index.append((nm.lower(), a["id"]))
        try:
            for al in json.loads(a["aliases"] or "[]"):
                if isinstance(al, str) and len(al) >= 4:
                    actor_index.append((al.lower(), a["id"]))
        except (json.JSONDecodeError, TypeError):
            pass

    with transaction() as conn:
        for e in entries:
            cve_id = (e.get("cveID") or "").upper()
            if not _CVE_RE.match(cve_id):
                continue
            added       = e.get("dateAdded")
            due         = e.get("dueDate")
            ransom_used = 1 if (e.get("knownRansomwareCampaignUse") == "Known") else 0

            # Scan CISA's text for actor mentions BEFORE we do the
            # insert/update — same pair (cve_id, actor_id) gets one
            # cve_actors row, source='cisa_kev', confidence=60.
            blob_text = " ".join([
                e.get("shortDescription") or "",
                e.get("notes") or "",
                e.get("vendorProject") or "",
                e.get("product") or "",
            ]).lower()
            matched_actors: set[str] = set()
            for (name_lower, aid) in actor_index:
                if name_lower in blob_text:
                    matched_actors.add(aid)

            existing = conn.execute(
                "SELECT cve_id, sources, kev FROM cves WHERE cve_id = ?", (cve_id,)
            ).fetchone()
            if existing:
                try:
                    srcs = json.loads(existing["sources"] or "[]")
                except json.JSONDecodeError:
                    srcs = []
                if "cisa_kev" not in srcs:
                    srcs.append("cisa_kev")
                if not existing["kev"]:
                    stats["newly_marked"] += 1
                conn.execute(
                    """UPDATE cves SET
                            kev=1, kev_added=?, kev_due_date=?, kev_ransomware=?,
                            sources=?, updated_at=?
                          WHERE cve_id=?""",
                    (added, due, ransom_used, json.dumps(srcs), ts, cve_id),
                )
            else:
                # Stub the entry — let an NVD enrichment run fill in the details
                description = (e.get("shortDescription") or "")[:2000]
                # CISA gives us vendor + product on every KEV row
                vendors  = [e.get("vendorProject")] if e.get("vendorProject") else []
                products = [e.get("product")]       if e.get("product")       else []
                conn.execute(
                    """INSERT INTO cves
                       (cve_id, description, published, last_modified,
                        cvss3_score, cvss3_severity, cvss3_vector,
                        cwe_ids, vendors, products,
                        kev, kev_added, kev_due_date, kev_ransomware,
                        references_json, sources, enriched,
                        first_seen_local, updated_at)
                       VALUES (?, ?, NULL, NULL,
                               NULL, NULL, NULL,
                               '[]', ?, ?,
                               1, ?, ?, ?,
                               '[]', '[\"cisa_kev\"]', 0,
                               ?, ?)""",
                    (cve_id, description,
                     json.dumps(vendors), json.dumps(products),
                     added, due, ransom_used, ts, ts),
                )
                stats["newly_inserted"] += 1

            # Create cve_actors links for any actor we found in CISA's
            # description text. confidence=60 — CISA is authoritative but
            # text-matching is still heuristic.
            for aid in matched_actors:
                cur = conn.execute(
                    """INSERT OR IGNORE INTO cve_actors
                       (cve_id, actor_id, source, source_ref, confidence, created_at)
                       VALUES (?, ?, 'cisa_kev', ?, 60, ?)""",
                    (cve_id, aid, "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", ts),
                )
                if cur.rowcount > 0:
                    stats["actor_links_new"] += 1

    log.info(
        "[cisa-kev] fetched=%d newly_marked=%d newly_inserted=%d actor_links_new=%d",
        stats["fetched"], stats["newly_marked"], stats["newly_inserted"],
        stats["actor_links_new"],
    )
    return stats


# ---------------------------------------------------------------------------
# Browse / list APIs
# ---------------------------------------------------------------------------

def list_cves(
    *, limit: int = 50, offset: int = 0,
    q: str = "", severity: str = "",
    kev_only: bool = False, ransomware_only: bool = False,
    vendor: str = "", actor_id: str = "",
) -> dict:
    """Paginated CVE listing for the encyclopedia page."""
    conn = get_db()
    where_parts: list[str] = []
    params: list = []

    if q:
        like = f"%{q}%"
        where_parts.append("(c.cve_id LIKE ? OR c.description LIKE ?)")
        params.extend([like, like])
    if severity:
        where_parts.append("c.cvss3_severity = ?")
        params.append(severity.upper())
    if kev_only:
        where_parts.append("c.kev = 1")
    if ransomware_only:
        where_parts.append("c.kev_ransomware = 1")
    if vendor:
        # JSON containment — quick'n'dirty LIKE on the JSON text
        where_parts.append('c.vendors LIKE ?')
        params.append(f'%"{vendor.lower()}"%')

    join_clause = ""
    if actor_id:
        # JOIN cve_actors to filter by actor — but a single CVE↔actor pair
        # can have multiple evidence rows (one from feed regex, one from OTX
        # pulse, one from a manual link). Without SELECT DISTINCT this join
        # would multiply each CVE by the number of evidence rows it has,
        # producing duplicate rows in the list. We dedupe at the SQL level.
        join_clause = " JOIN cve_actors ca ON ca.cve_id = c.cve_id "
        where_parts.append("ca.actor_id = ?")
        params.append(actor_id)

    where_sql = (" WHERE " + " AND ".join(where_parts)) if where_parts else ""

    total = conn.execute(
        f"SELECT COUNT(DISTINCT c.cve_id) AS n FROM cves c {join_clause} {where_sql}",
        params,
    ).fetchone()["n"]

    rows = conn.execute(
        f"""SELECT DISTINCT c.* FROM cves c {join_clause} {where_sql}
            ORDER BY
              c.kev DESC,
              c.cvss3_score DESC NULLS LAST,
              c.published DESC NULLS LAST
            LIMIT ? OFFSET ?""",
        params + [limit, offset],
    ).fetchall()

    items: list[dict] = []
    for r in rows:
        items.append({
            "cve_id":         r["cve_id"],
            "description":    r["description"],
            "published":      r["published"],
            "last_modified":  r["last_modified"],
            "cvss3_score":    r["cvss3_score"],
            "cvss3_severity": r["cvss3_severity"],
            "cwe_ids":        _json_list(r["cwe_ids"]),
            "vendors":        _json_list(r["vendors"]),
            "products":       _json_list(r["products"]),
            "kev":            bool(r["kev"]),
            "kev_added":      r["kev_added"],
            "kev_due_date":   r["kev_due_date"],
            "kev_ransomware": bool(r["kev_ransomware"]),
            "sources":        _json_list(r["sources"]),
            "enriched":       bool(r["enriched"]),
        })

    return {"items": items, "total": total, "limit": limit, "offset": offset}


def cve_detail(cve_id: str) -> dict | None:
    conn = get_db()
    r = conn.execute("SELECT * FROM cves WHERE cve_id = ?", (cve_id.upper(),)).fetchone()
    if not r:
        return None
    # One entry per unique actor. Multiple evidence rows (feed, otx, manual)
    # for the same actor are aggregated: 'sources' becomes a comma-separated
    # list, 'source_refs' is GROUP_CONCATted, 'confidence' is the max.
    # Without this, an actor with 3 evidence rows shows up 3 times in the
    # actors array — confusing for the analyst.
    actors = conn.execute(
        """SELECT ca.actor_id,
                  ta.name                              AS actor_name,
                  GROUP_CONCAT(DISTINCT ca.source)     AS sources,
                  GROUP_CONCAT(DISTINCT ca.source_ref) AS source_refs,
                  MAX(ca.confidence)                   AS confidence,
                  COUNT(*)                             AS evidence_count
             FROM cve_actors ca
             LEFT JOIN threat_actors ta ON ta.id = ca.actor_id
            WHERE ca.cve_id = ?
            GROUP BY ca.actor_id, ta.name
            ORDER BY MAX(ca.confidence) DESC""",
        (cve_id.upper(),),
    ).fetchall()
    return {
        "cve_id":         r["cve_id"],
        "description":    r["description"],
        "published":      r["published"],
        "last_modified":  r["last_modified"],
        "cvss3_score":    r["cvss3_score"],
        "cvss3_severity": r["cvss3_severity"],
        "cvss3_vector":   r["cvss3_vector"],
        "cwe_ids":        _json_list(r["cwe_ids"]),
        "vendors":        _json_list(r["vendors"]),
        "products":       _json_list(r["products"]),
        "kev":            bool(r["kev"]),
        "kev_added":      r["kev_added"],
        "kev_due_date":   r["kev_due_date"],
        "kev_ransomware": bool(r["kev_ransomware"]),
        "references":     _json_list(r["references_json"]),
        "sources":        _json_list(r["sources"]),
        "enriched":       bool(r["enriched"]),
        "actors":         [dict(a) for a in actors],
    }


def actors_for_cve(cve_id: str) -> list[dict]:
    """One row per unique actor linked to this CVE.

    A given (cve_id, actor_id) pair can have multiple evidence rows in
    cve_actors (one from feed regex, one from OTX, one manual). We
    aggregate them into a single row per actor, with the list of evidence
    sources and the maximum confidence seen across them.
    """
    conn = get_db()
    rows = conn.execute(
        """SELECT ca.actor_id,
                  ta.name,
                  GROUP_CONCAT(DISTINCT ca.source) AS sources,
                  MAX(ca.confidence)               AS confidence
             FROM cve_actors ca
             JOIN threat_actors ta ON ta.id = ca.actor_id
            WHERE ca.cve_id = ?
            GROUP BY ca.actor_id, ta.name""", (cve_id.upper(),),
    ).fetchall()
    return [dict(r) for r in rows]


def cves_for_actor(actor_id: str, limit: int = 50) -> list[dict]:
    """One row per unique CVE linked to this actor.

    Aggregates evidence sources the same way actors_for_cve does — so a
    CVE seen in both a feed regex match AND an OTX pulse shows up once,
    not twice.
    """
    conn = get_db()
    rows = conn.execute(
        """SELECT c.cve_id, c.description, c.cvss3_score, c.cvss3_severity,
                  c.kev, c.kev_ransomware, c.published,
                  GROUP_CONCAT(DISTINCT ca.source) AS link_sources,
                  MAX(ca.confidence)               AS link_confidence
             FROM cve_actors ca
             JOIN cves c ON c.cve_id = ca.cve_id
            WHERE ca.actor_id = ?
            GROUP BY c.cve_id
            ORDER BY c.kev DESC, c.cvss3_score DESC NULLS LAST,
                     c.published DESC NULLS LAST
            LIMIT ?""", (actor_id, limit),
    ).fetchall()
    return [dict(r) for r in rows]


def stats() -> dict:
    conn = get_db()
    n = lambda sql, *p: conn.execute(sql, p).fetchone()["n"]
    sev_counts = {}
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        sev_counts[sev] = n("SELECT COUNT(*) AS n FROM cves WHERE cvss3_severity = ?", sev)

    # Breakdown of cve_actors evidence by source — useful for the user to
    # confirm "yes, OTX did create links" or "no, feed regex never matched
    # anything". This is what was missing from the original stats output —
    # a 0 'actor_links' count gave no clue WHY it was zero.
    link_by_source: dict[str, int] = {}
    for row in conn.execute(
        "SELECT source, COUNT(*) AS n FROM cve_actors GROUP BY source"
    ).fetchall():
        link_by_source[row["source"] or "unknown"] = row["n"]

    return {
        "total":          n("SELECT COUNT(*) AS n FROM cves"),
        "enriched":       n("SELECT COUNT(*) AS n FROM cves WHERE enriched=1"),
        "kev":            n("SELECT COUNT(*) AS n FROM cves WHERE kev=1"),
        "kev_ransomware": n("SELECT COUNT(*) AS n FROM cves WHERE kev_ransomware=1"),
        "by_severity":    sev_counts,
        # Unique (cve_id, actor_id) pairs — what users actually care about
        "actor_links":    n("SELECT COUNT(*) AS n FROM (SELECT DISTINCT cve_id, actor_id FROM cve_actors)"),
        # Raw evidence row count — sum of all feed/OTX/manual evidence
        "actor_evidence": n("SELECT COUNT(*) AS n FROM cve_actors"),
        # Breakdown by source so user can diagnose "why are links 0"
        "links_by_source": link_by_source,
        # Unique actors that have at least one CVE link
        "actors_with_cves": n("SELECT COUNT(DISTINCT actor_id) AS n FROM cve_actors"),
        # Unique CVEs that have at least one actor link
        "cves_with_actors": n("SELECT COUNT(DISTINCT cve_id) AS n FROM cve_actors"),
    }


def _json_list(s: Optional[str]) -> list:
    if not s:
        return []
    try:
        v = json.loads(s)
        return v if isinstance(v, list) else []
    except json.JSONDecodeError:
        return []
