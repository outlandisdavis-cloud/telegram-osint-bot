"""Opt-in purge of earlier group/member/message/sighting rows.

Old databases still open: this script does not drop tables. It copies the
SQLite file first, then deletes rows only after a typed confirmation.

    python scripts/purge_group_data.py
    python scripts/purge_group_data.py --db path/to/osint.db

Do not run this unless you intend to erase previously collected group data.
"""
from __future__ import annotations

import argparse
import os
import shutil
import sqlite3
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIRM = "DELETE GROUP DATA"
TABLES = (
    "chat_members",
    "messages",
    "chat_counts",
    "watches",
    "chats",
)


def _default_db() -> str:
    return os.path.join(ROOT, os.getenv("DB_PATH", "osint.db").strip() or "osint.db")


def backup_db(path: str) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = f"{path}.bak-{stamp}"
    shutil.copy2(path, dest)
    for suffix in ("-wal", "-shm"):
        extra = path + suffix
        if os.path.exists(extra):
            shutil.copy2(extra, dest + suffix)
    return dest


def purge(path: str) -> dict[str, int]:
    conn = sqlite3.connect(path)
    try:
        counts: dict[str, int] = {}
        existing = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        for table in TABLES:
            if table not in existing:
                counts[table] = 0
                continue
            cur = conn.execute(f"DELETE FROM {table}")
            counts[table] = cur.rowcount if cur.rowcount is not None else 0
        if "messages_fts" in existing:
            conn.execute("INSERT INTO messages_fts(messages_fts) VALUES ('delete-all')")
        conn.commit()
        return counts
    finally:
        conn.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Purge earlier group collection rows.")
    parser.add_argument("--db", default=_default_db(), help="SQLite database path")
    args = parser.parse_args(argv)
    path = args.db
    if not os.path.exists(path):
        print(f"Database not found: {path}")
        return 1

    print("This deletes earlier group, member, message, sighting, watch, and chat rows.")
    print("Tables are kept so the database still opens. A backup is written first.")
    print(f"Database: {path}")
    typed = input(f'Type {CONFIRM} to continue: ').strip()
    if typed != CONFIRM:
        print("Confirmation did not match — nothing was deleted.")
        return 1

    backup = backup_db(path)
    print(f"Backup: {backup}")
    counts = purge(path)
    for table, count in counts.items():
        print(f"  {table}: {count} row(s) deleted")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
