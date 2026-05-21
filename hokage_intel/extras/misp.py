"""
MISP JSON event format I/O.

Export: serialize selected IOCs as a single MISP-compatible Event.
Import: accept a MISP Event JSON and create IOCs from its attributes.

Compatible with MISP 2.4.x format. We don't try to reproduce every attribute
type — just the ones that map cleanly to our IOC types.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

from ..db import get_db, transaction
from ..utils.timing import now_iso, sha256_id


# MISP attribute "type" -> our IOC type
_MISP_TO_IOC = {
    "ip-src": "ip", "ip-dst": "ip",
    "domain": "domain", "hostname": "domain",
    "url": "url", "uri": "url",
    "md5": "md5",
    "sha1": "sha1",
    "sha256": "sha256",
    "sha512": "sha512",
    "email-src": "email", "email-dst": "email",
    "vulnerability": "cve",
    "as": "asn", "AS": "asn",
}

# Reverse: our IOC type -> MISP attribute type
_IOC_TO_MISP = {
    "ip": "ip-dst",
    "ipv6": "ip-dst",
    "domain": "domain",
    "url": "url",
    "md5": "md5",
    "sha1": "sha1",
    "sha256": "sha256",
    "sha512": "sha512",
    "email": "email-src",
    "cve": "vulnerability",
    "asn": "AS",
}


def export_iocs(ioc_ids: list[str] | None = None, info: str | None = None) -> dict:
    """
    Export IOCs to a MISP Event dict.

    If ioc_ids is None, exports all IOCs.
    """
    conn = get_db()
    if ioc_ids:
        placeholders = ",".join("?" * len(ioc_ids))
        rows = conn.execute(
            f"SELECT * FROM iocs WHERE id IN ({placeholders})", ioc_ids
        ).fetchall()
    else:
        rows = conn.execute("SELECT * FROM iocs ORDER BY last_seen DESC").fetchall()

    attrs = []
    for r in rows:
        misp_type = _IOC_TO_MISP.get(r["type"])
        if not misp_type:
            continue
        attrs.append({
            "type": misp_type,
            "category": _category_for(r["type"]),
            "to_ids": True,
            "uuid": r["id"],
            "value": r["value"],
            "comment": r["analyst_notes"] or "",
            "timestamp": _to_misp_ts(r["last_seen"]),
            "Tag": _tags_for(r),
        })

    event = {
        "Event": {
            "uuid": sha256_id("misp_event", now_iso()),
            "info": info or "Hokage Intel export",
            "date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            "timestamp": str(int(datetime.now(timezone.utc).timestamp())),
            "analysis": "1",
            "threat_level_id": "2",
            "distribution": "0",
            "Attribute": attrs,
            "Tag": [{"name": "hokage-intel:export"}],
        }
    }
    return event


def import_event(payload: dict) -> dict:
    """Import a MISP Event JSON, creating/updating IOCs."""
    event = payload.get("Event") or payload  # tolerate either shape
    attrs = event.get("Attribute") or []

    created = 0
    skipped = 0
    ts = now_iso()

    with transaction() as conn:
        for a in attrs:
            misp_type = a.get("type")
            value = (a.get("value") or "").strip()
            if not misp_type or not value:
                skipped += 1
                continue
            ioc_type = _MISP_TO_IOC.get(misp_type)
            if not ioc_type:
                skipped += 1
                continue

            ioc_id = sha256_id("ioc", ioc_type, value)[:32]
            tags = []
            for t in a.get("Tag") or []:
                if isinstance(t, dict) and t.get("name"):
                    tags.append(t["name"])

            conn.execute(
                """
                INSERT INTO iocs
                  (id, type, value, severity, tags, analyst_notes,
                   confidence, tlp, first_seen, last_seen, enriched)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                ON CONFLICT(type, value) DO UPDATE SET
                  last_seen = excluded.last_seen,
                  tags = excluded.tags
                """,
                (
                    ioc_id, ioc_type, value, "info",
                    json.dumps(tags), a.get("comment") or "",
                    50, "WHITE", ts, ts,
                ),
            )
            created += 1

    return {"ok": True, "created": created, "skipped": skipped, "total": len(attrs)}


def _category_for(ioc_type: str) -> str:
    return {
        "ip": "Network activity",
        "ipv6": "Network activity",
        "domain": "Network activity",
        "url": "Network activity",
        "md5": "Payload delivery",
        "sha1": "Payload delivery",
        "sha256": "Payload delivery",
        "sha512": "Payload delivery",
        "email": "Payload delivery",
        "cve": "External analysis",
        "asn": "Network activity",
    }.get(ioc_type, "External analysis")


def _to_misp_ts(iso: str | None) -> str:
    if not iso:
        return str(int(datetime.now(timezone.utc).timestamp()))
    try:
        return str(int(datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()))
    except Exception:
        return str(int(datetime.now(timezone.utc).timestamp()))


def _tags_for(row) -> list[dict]:
    tags = []
    if row["tags"]:
        try:
            for t in json.loads(row["tags"]):
                tags.append({"name": t})
        except Exception:
            pass
    if row["severity"] and row["severity"] != "info":
        tags.append({"name": f"hokage:severity={row['severity']}"})
    if row["tlp"]:
        tags.append({"name": f"tlp:{row['tlp'].lower()}"})
    return tags
