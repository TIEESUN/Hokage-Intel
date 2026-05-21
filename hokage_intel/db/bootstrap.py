"""
hokage_intel.db.bootstrap
=========================

Run on first start (and every restart — idempotent).

  - Creates all tables / indexes
  - Seeds default sources (RSS feeds)
  - Seeds MCP taxonomy
  - Notes: Threat-actor encyclopedia is downloaded lazily on first /actors hit
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from ..config import SEED_DIR
from .connection import get_db, init_db, transaction


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# Source IDs that were seeded in earlier builds but turned out to be broken
# (JS-rendered SPAs, dead RSS endpoints, etc.) and need to be removed from
# users' existing databases on next boot. This list is append-only.
_RETIRED_SOURCE_IDS = {
    "src_mandiant",          # Google Cloud Threat Intel — JS-rendered, can't scrape
    "src_swig",              # PortSwigger Daily Swig — JS-rendered
    "src_h1",                # HackerOne hacktivity.rss — feed dropped
    "src_malpedia_lib",      # Old type='article' placeholder; replaced by html-scrape seed
}


def _purge_retired_sources() -> int:
    """Remove sources we no longer ship. Idempotent — runs every boot."""
    conn = get_db()
    placeholders = ",".join("?" * len(_RETIRED_SOURCE_IDS))
    with transaction() as conn2:
        # Drop their feeds + the source rows themselves
        conn2.execute(f"DELETE FROM feeds WHERE source_id IN ({placeholders})", tuple(_RETIRED_SOURCE_IDS))
        cur = conn2.execute(f"DELETE FROM sources WHERE id IN ({placeholders})", tuple(_RETIRED_SOURCE_IDS))
        return cur.rowcount or 0


def _migrate_renamed_sources() -> int:
    """Apply in-place updates to sources whose URL or display name changed.

    Each entry: (source_id, new_name, new_identifier, only_if_old_identifier).
    The 4th element is a list of old identifiers we'll match against — we
    only update if the current identifier matches one of these, so users
    who've manually set a different URL aren't clobbered.
    """
    migrations = [
        # Google TAG blog → Google Threat Intelligence (Mandiant-era unified feed)
        (
            "src_googletag",
            "Google Threat Intelligence",
            "https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v",
            ["https://blog.google/threat-analysis-group/rss/"],
        ),
    ]
    conn = get_db()
    updated = 0
    with transaction() as txn:
        for sid, new_name, new_id, old_ids in migrations:
            row = conn.execute(
                "SELECT identifier FROM sources WHERE id = ?", (sid,),
            ).fetchone()
            if not row:
                continue
            current = row["identifier"]
            if current not in old_ids:
                continue  # user customized it, leave alone
            txn.execute(
                "UPDATE sources SET name = ?, identifier = ?, "
                "consecutive_failures = 0, retired = 0 WHERE id = ?",
                (new_name, new_id, sid),
            )
            updated += 1
    return updated


def _seed_sources() -> int:
    seed_file = SEED_DIR / "feeds_seed.json"
    if not seed_file.exists():
        print(f"[!] No seed file at {seed_file} — skipping source seeding.")
        return 0

    data = json.loads(seed_file.read_text())
    conn = get_db()
    cursor = conn.execute("SELECT COUNT(*) FROM sources")
    if cursor.fetchone()[0] > 0:
        return 0  # already seeded

    inserted = 0
    with transaction() as conn:
        for entry in data:
            try:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO sources
                      (id, name, type, identifier, category, active, scrape_count, created_at)
                    VALUES (?, ?, ?, ?, ?, 1, 0, ?)
                    """,
                    (
                        entry["id"],
                        entry["name"],
                        entry["type"],
                        entry["identifier"],
                        entry.get("category", "general"),
                        _now(),
                    ),
                )
                inserted += 1
            except Exception as e:
                print(f"[!] Failed to seed source {entry.get('name')}: {e}")
    return inserted


# Default Telegram channels we seed on first run. Chosen for being well-known
# threat-intel / OSINT aggregators with public previews. Users can prune or
# add their own from the /sources page.
#
# All of these are public channels that openly post to anyone. We never seed
# private or invite-only channels.
_DEFAULT_TELEGRAM_CHANNELS = [
    ("vxunderground",       "vx-underground",        "vendor"),
    ("DailyDarkWeb",        "Daily Dark Web",        "general"),
    ("cyberpressbreaking",  "Cyber Press Breaking",  "general"),
    ("ThreatMon_OSINT",     "ThreatMon OSINT",       "vendor"),
    ("cyberalerts",         "Cyber Alerts",          "cve"),
]


def _seed_telegram_channels() -> int:
    """Add a curated set of public Telegram channels if none exist yet.

    Runs idempotently: only inserts each channel if a telegram-type source
    with that identifier doesn't already exist. Safe to call on every boot.
    """
    conn = get_db()
    existing = conn.execute(
        "SELECT identifier FROM sources WHERE type = 'telegram'"
    ).fetchall()
    existing_set = {row["identifier"].lower() for row in existing}

    inserted = 0
    with transaction() as txn:
        for channel, display, category in _DEFAULT_TELEGRAM_CHANNELS:
            if channel.lower() in existing_set:
                continue
            sid = f"src_tg_{channel}"[:32]
            try:
                txn.execute(
                    """
                    INSERT OR IGNORE INTO sources
                      (id, name, type, identifier, category, active,
                       scrape_count, consecutive_failures, retired, created_at)
                    VALUES (?, ?, 'telegram', ?, ?, 1, 0, 0, 0, ?)
                    """,
                    (sid, f"Telegram: {display}", channel, category, _now()),
                )
                inserted += 1
            except Exception as e:
                print(f"[!] Failed to seed Telegram channel {channel}: {e}")
    return inserted


def _seed_mcp_taxonomy() -> int:
    seed_file = SEED_DIR / "mcp_taxonomy.json"
    if not seed_file.exists():
        return 0
    # Stored on disk — loaded into memory by the AI module on demand.
    return 1


def _seed_phishing_sigs() -> int:
    seed_file = SEED_DIR / "phishing_signatures.json"
    if not seed_file.exists():
        return 0
    data = json.loads(seed_file.read_text())
    conn = get_db()
    cursor = conn.execute("SELECT COUNT(*) FROM phishing_signatures")
    if cursor.fetchone()[0] > 0:
        return 0

    inserted = 0
    with transaction() as conn:
        for entry in data:
            try:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO phishing_signatures
                      (id, kit_name, signature, sig_type, added_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        entry["id"],
                        entry.get("kit_name"),
                        entry["signature"],
                        entry["sig_type"],
                        _now(),
                    ),
                )
                inserted += 1
            except Exception as e:
                print(f"[!] Failed to seed phishing sig: {e}")
    return inserted


def main() -> int:
    print("[+] Initializing schema...")
    init_db()
    print("[+] Schema ready.")

    purged = _purge_retired_sources()
    if purged:
        print(f"[+] Purged {purged} retired source(s) from earlier builds.")

    migrated = _migrate_renamed_sources()
    if migrated:
        print(f"[+] Migrated {migrated} renamed source(s).")

    s = _seed_sources()
    if s:
        print(f"[+] Seeded {s} RSS sources.")
    else:
        print("[+] Sources already seeded (or seed file missing).")

    tg = _seed_telegram_channels()
    if tg:
        print(f"[+] Seeded {tg} Telegram channel(s).")

    if _seed_mcp_taxonomy():
        print("[+] MCP taxonomy seed file present.")

    p = _seed_phishing_sigs()
    if p:
        print(f"[+] Seeded {p} phishing kit signatures.")

    print("[+] Bootstrap complete.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
