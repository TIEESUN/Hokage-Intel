"""
SQLite connection layer.

Single shared connection with WAL mode, ~5s busy timeout, thread-safe via
SQLite's own locking. We use sqlite3 directly to avoid ORM bloat and to keep
zero external dependencies.
"""
from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from ..config import DB_PATH


_lock = threading.Lock()
_connection: sqlite3.Connection | None = None


def _connect(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(
        path,
        check_same_thread=False,
        isolation_level=None,  # autocommit; we manage TXNs explicitly
        timeout=10.0,
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    return conn


def get_db() -> sqlite3.Connection:
    """Return the shared SQLite connection, opening it on first use."""
    global _connection
    if _connection is None:
        with _lock:
            if _connection is None:
                DB_PATH.parent.mkdir(exist_ok=True, parents=True)
                _connection = _connect(DB_PATH)
    return _connection


@contextmanager
def transaction() -> Iterator[sqlite3.Connection]:
    """Context manager wrapping operations in BEGIN/COMMIT (or ROLLBACK)."""
    conn = get_db()
    with _lock:
        conn.execute("BEGIN")
        try:
            yield conn
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise


def init_db() -> None:
    """Create all tables and indexes. Idempotent.

    Also performs lightweight column-add migrations so older DBs from
    previous versions get patched silently — no manual `db migrate` step.
    """
    from .schema import SCHEMA_STATEMENTS

    conn = get_db()
    for stmt in SCHEMA_STATEMENTS:
        conn.execute(stmt)

    # --- Lightweight migrations for older databases ---
    _add_column_if_missing(conn, "sources", "consecutive_failures", "INTEGER NOT NULL DEFAULT 0")
    _add_column_if_missing(conn, "sources", "retired", "INTEGER NOT NULL DEFAULT 0")
    _add_column_if_missing(conn, "malware_families", "category", "TEXT")
    _add_column_if_missing(conn, "actor_iocs", "source_ref", "TEXT")
    # Records the timestamp of the most recent OTX-import attempt for each
    # actor (success or failure). Used by the OTX importer to rotate the
    # queue — without this, actors that always fail would re-appear at the
    # front of every batch and starve actors that haven't been tried yet.
    _add_column_if_missing(conn, "threat_actors", "last_otx_attempt_at", "TEXT")
    _migrate_sources_check_constraint(conn)
    _drop_legacy_malpedia_source(conn)


def _drop_legacy_malpedia_source(conn: sqlite3.Connection) -> None:
    """Older versions seeded a 'Malpedia Library' source (type 'article' or
    'malpedia') as if it were an RSS/HTML feed. We've determined Malpedia
    can't be cleanly scraped — its library page hides outbound URLs in JS.
    So Malpedia is encyclopedia-only now. Drop the placeholder source row
    so it doesn't show up as a permanently-failing entry on /sources.

    NOTE: per-actor Malpedia extras in the settings table AND the
    malware_families / actor_families tables ARE preserved because the
    encyclopedia integration uses them. An earlier rollback attempt dropped
    them too — this version doesn't.
    """
    try:
        conn.execute(
            "DELETE FROM sources WHERE id = 'src_malpedia_lib' "
            "OR name = 'Malpedia Library'"
        )
    except sqlite3.OperationalError:
        pass


def _migrate_sources_check_constraint(conn: sqlite3.Connection) -> None:
    """If the sources table has an old CHECK that doesn't permit all the
    types we now support ('html'), rebuild it. SQLite can't ALTER a CHECK
    constraint, so we have to do the classic dance: rename, recreate, copy,
    drop.

    Also wipes any orphan source rows whose `type` is no longer in the
    canonical set — historically that's `malpedia` rows seeded by an older
    version. Running on the migrated table without this would cause a
    CHECK violation when importing existing rows; running before the
    migration would leave a stale row that no ingester knows what to do with.
    """
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='sources'"
    ).fetchone()
    if not row or not row[0]:
        return
    current_sql = row[0]
    needs_rebuild = "'html'" not in current_sql
    has_stale_malpedia = bool(conn.execute(
        "SELECT 1 FROM sources WHERE type = 'malpedia' LIMIT 1"
    ).fetchone())
    if not needs_rebuild and not has_stale_malpedia:
        return
    if "CHECK(type" not in current_sql and "CHECK (type" not in current_sql:
        return
    try:
        conn.execute("BEGIN")
        # Drop any rows whose type isn't in the new canonical set — would block the
        # INSERT step below otherwise.
        conn.execute(
            "DELETE FROM sources WHERE type NOT IN "
            "('rss','telegram','article','manual','json','html')"
        )
        conn.execute("ALTER TABLE sources RENAME TO sources_old")
        from .schema import SCHEMA_STATEMENTS
        for stmt in SCHEMA_STATEMENTS:
            if "CREATE TABLE IF NOT EXISTS sources" in stmt:
                conn.execute(stmt)
                break
        old_cols = [r[1] for r in conn.execute("PRAGMA table_info(sources_old)").fetchall()]
        new_cols = [r[1] for r in conn.execute("PRAGMA table_info(sources)").fetchall()]
        common = [c for c in old_cols if c in new_cols]
        col_list = ", ".join(common)
        conn.execute(
            f"INSERT INTO sources ({col_list}) SELECT {col_list} FROM sources_old"
        )
        conn.execute("DROP TABLE sources_old")
        conn.execute("COMMIT")
    except sqlite3.OperationalError:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass


def _add_column_if_missing(conn: sqlite3.Connection, table: str, column: str, ddl: str) -> None:
    """Add a column to a table if it doesn't already exist. SQLite has no
    'ADD COLUMN IF NOT EXISTS' so we check pragma."""
    rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    existing = {r[1] for r in rows}
    if column not in existing:
        try:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
        except sqlite3.OperationalError:
            pass  # column probably added by a parallel call


def close_db() -> None:
    global _connection
    if _connection is not None:
        _connection.close()
        _connection = None
