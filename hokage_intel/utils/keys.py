"""API key store. Keys live in SQLite api_keys table — never leave the host."""
from __future__ import annotations

from ..db import get_db, transaction
from .timing import now_iso


# Tools that share the abuse.ch unified auth-key.
# A user can either set the per-tool key OR the shared "abusech" key — either works.
_ABUSECH_FAMILY = {"urlhaus", "threatfox", "malware_bazaar", "yaraify"}


def get_key(tool: str) -> str | None:
    conn = get_db()
    row = conn.execute(
        "SELECT key_value, valid FROM api_keys WHERE tool = ?", (tool,)
    ).fetchone()
    if row and row["valid"] and row["key_value"]:
        return row["key_value"]

    # abuse.ch fallback: if the tool-specific key isn't set, try the shared key.
    if tool in _ABUSECH_FAMILY:
        row = conn.execute(
            "SELECT key_value, valid FROM api_keys WHERE tool = 'abusech'"
        ).fetchone()
        if row and row["valid"] and row["key_value"]:
            return row["key_value"]

    return None


def set_key(tool: str, value: str) -> None:
    if not value or not value.strip():
        delete_key(tool)
        return
    with transaction() as conn:
        conn.execute(
            """
            INSERT INTO api_keys (tool, key_value, added_at, last_validated, valid)
            VALUES (?, ?, ?, NULL, 1)
            ON CONFLICT(tool) DO UPDATE SET
              key_value = excluded.key_value,
              added_at = excluded.added_at,
              valid = 1
            """,
            (tool, value.strip(), now_iso()),
        )


def delete_key(tool: str) -> None:
    with transaction() as conn:
        conn.execute("DELETE FROM api_keys WHERE tool = ?", (tool,))


def list_keys() -> list[dict]:
    """Return all configured keys, masked."""
    conn = get_db()
    rows = conn.execute(
        "SELECT tool, key_value, added_at, last_validated, valid FROM api_keys"
    ).fetchall()
    out = []
    for r in rows:
        kv = r["key_value"] or ""
        masked = (
            kv[:4] + "*" * max(0, len(kv) - 8) + kv[-4:] if len(kv) > 8 else "***"
        )
        out.append({
            "tool": r["tool"],
            "masked": masked,
            "added_at": r["added_at"],
            "last_validated": r["last_validated"],
            "valid": bool(r["valid"]),
        })
    return out
