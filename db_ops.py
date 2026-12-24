"""Operational tables and queries: audit trail, governance settings, investigations,
re-check watches, full-text message search, and retention purges.

Mixed into db.Database so every query runs on the same connection.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

import aiosqlite

from utils.fmt import utcnow

OPS_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts       TEXT NOT NULL,
    actor_id INTEGER NOT NULL,
    command  TEXT NOT NULL,
    args     TEXT,
    purpose  TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_actor_ts ON audit_log (actor_id, ts);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    ts    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS do_not_target (
    identifier TEXT PRIMARY KEY,
    note       TEXT,
    added_ts   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS investigations (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts       TEXT NOT NULL,
    actor_id INTEGER NOT NULL,
    target   TEXT NOT NULL,
    kind     TEXT NOT NULL,
    report   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS recheck_watches (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id    INTEGER NOT NULL,
    chat_id     INTEGER NOT NULL,
    username    TEXT NOT NULL,
    sites       TEXT NOT NULL DEFAULT '[]',
    created_ts  TEXT NOT NULL,
    last_run_ts TEXT,
    UNIQUE (owner_id, username)
);

CREATE TABLE IF NOT EXISTS user_photos (
    user_id INTEGER PRIMARY KEY,
    phash   TEXT NOT NULL,
    ts      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS public_posts (
    handle  TEXT NOT NULL,
    post_id INTEGER NOT NULL,
    ts      TEXT,
    text    TEXT,
    url     TEXT,
    PRIMARY KEY (handle, post_id)
);
CREATE INDEX IF NOT EXISTS idx_public_posts_handle ON public_posts (handle, post_id);

CREATE TABLE IF NOT EXISTS entities (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    kind       TEXT NOT NULL,
    value      TEXT NOT NULL,
    label      TEXT,
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL,
    UNIQUE (kind, value)
);

CREATE TABLE IF NOT EXISTS entity_edges (
    from_id    INTEGER NOT NULL,
    to_id      INTEGER NOT NULL,
    relation   TEXT NOT NULL,
    evidence   TEXT,
    confidence REAL NOT NULL DEFAULT 0.5,
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL,
    PRIMARY KEY (from_id, to_id, relation)
);

CREATE TABLE IF NOT EXISTS infra_watches (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id    INTEGER NOT NULL,
    chat_id     INTEGER NOT NULL,
    kind        TEXT NOT NULL,
    target      TEXT NOT NULL,
    snapshot    TEXT NOT NULL DEFAULT '{}',
    created_ts  TEXT NOT NULL,
    last_run_ts TEXT,
    UNIQUE (owner_id, kind, target)
);
"""

FTS_SCHEMA = """
CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
    text, content='messages', content_rowid='rowid'
);
CREATE TRIGGER IF NOT EXISTS messages_ai AFTER INSERT ON messages BEGIN
    INSERT INTO messages_fts(rowid, text) VALUES (new.rowid, new.text);
END;
CREATE TRIGGER IF NOT EXISTS messages_ad AFTER DELETE ON messages BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, text) VALUES ('delete', old.rowid, old.text);
END;
CREATE TRIGGER IF NOT EXISTS messages_au AFTER UPDATE ON messages BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, text) VALUES ('delete', old.rowid, old.text);
    INSERT INTO messages_fts(rowid, text) VALUES (new.rowid, new.text);
END;
"""


def _fts_query(raw: str) -> str | None:
    """Turn free text into a safe FTS5 query: each word a quoted prefix term."""
    words = re.findall(r"\w+", raw or "")
    if not words:
        return None
    return " ".join(f'"{w}"*' for w in words)


def _days_ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")


class OpsMixin:
    # --- schema -----------------------------------------------------------------

    async def _init_ops(self) -> None:
        await self._conn.executescript(OPS_SCHEMA)  # type: ignore[union-attr]
        # Older databases gain the structured-case columns in place.
        await self._ensure_column("investigations", "findings", "TEXT")
        await self._ensure_column("investigations", "report_hash", "TEXT")
        await self._ensure_column("investigations", "shared", "INTEGER NOT NULL DEFAULT 0")
        exists = await self._fetchone(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'messages_fts'"
        )
        if exists is None:
            await self._conn.executescript(FTS_SCHEMA)  # type: ignore[union-attr]
            await self._conn.execute(  # type: ignore[union-attr]
                "INSERT INTO messages_fts(messages_fts) VALUES ('rebuild')"
            )

    # --- audit trail --------------------------------------------------------------

    async def audit_add(
        self, actor_id: int, command: str, args: str | None, purpose: str | None
    ) -> None:
        await self._conn.execute(  # type: ignore[union-attr]
            "INSERT INTO audit_log (ts, actor_id, command, args, purpose) VALUES (?, ?, ?, ?, ?)",
            (utcnow(), actor_id, command, (args or "")[:300], purpose),
        )

    async def audit_recent(self, actor_id: int, limit: int = 15) -> list[aiosqlite.Row]:
        return await self._fetchall(
            "SELECT ts, command, args, purpose FROM audit_log WHERE actor_id = ? "
            "ORDER BY id DESC LIMIT ?",
            (actor_id, limit),
        )

    async def audit_count(self, actor_id: int, commands: tuple[str, ...], hours: int) -> int:
        since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat(timespec="seconds")
        marks = ",".join("?" * len(commands))
        row = await self._fetchone(
            f"SELECT COUNT(*) AS c FROM audit_log WHERE actor_id = ? AND ts >= ? "
            f"AND command IN ({marks})",
            (actor_id, since, *commands),
        )
        return int(row["c"]) if row else 0

    async def audit_phone_count(self, actor_id: int, hours: int) -> int:
        """Contact-import attempts: /phone, plus /lookup given a +number."""
        since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat(timespec="seconds")
        row = await self._fetchone(
            "SELECT COUNT(*) AS c FROM audit_log WHERE actor_id = ? AND ts >= ? "
            "AND (command = 'phone' OR (command = 'lookup' AND args LIKE '+%'))",
            (actor_id, since),
        )
        return int(row["c"]) if row else 0

    async def audit_purge(self, days: int) -> int:
        cur = await self._conn.execute(  # type: ignore[union-attr]
            "DELETE FROM audit_log WHERE ts < ?", (_days_ago(days),)
        )
        return cur.rowcount

    # --- settings & purpose ----------------------------------------------------------

    async def set_purpose(self, actor_id: int, text: str) -> None:
        await self._conn.execute(  # type: ignore[union-attr]
            "INSERT INTO settings (key, value, ts) VALUES (?, ?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value, ts = excluded.ts",
            (f"purpose:{actor_id}", text[:200], utcnow()),
        )

    async def get_purpose(self, actor_id: int, max_hours: int) -> str | None:
        row = await self._fetchone(
            "SELECT value, ts FROM settings WHERE key = ?", (f"purpose:{actor_id}",)
        )
        if row is None:
            return None
        age = datetime.now(timezone.utc) - datetime.fromisoformat(row["ts"])
        return row["value"] if age <= timedelta(hours=max_hours) else None

    # --- do-not-target list ------------------------------------------------------------

    async def dnt_add(self, identifier: str, note: str | None) -> bool:
        cur = await self._conn.execute(  # type: ignore[union-attr]
            "INSERT OR IGNORE INTO do_not_target (identifier, note, added_ts) VALUES (?, ?, ?)",
            (identifier, (note or "")[:200], utcnow()),
        )
        return cur.rowcount > 0

    async def dnt_remove(self, identifier: str) -> bool:
        cur = await self._conn.execute(  # type: ignore[union-attr]
            "DELETE FROM do_not_target WHERE identifier = ?", (identifier,)
        )
        return cur.rowcount > 0

    async def dnt_note(self, identifier: str) -> str | None:
        """None = not listed. Empty string = listed without a note."""
        row = await self._fetchone(
            "SELECT note FROM do_not_target WHERE identifier = ?", (identifier,)
        )
        return None if row is None else (row["note"] or "")

    async def dnt_list(self) -> list[aiosqlite.Row]:
        return await self._fetchall(
            "SELECT identifier, note, added_ts FROM do_not_target ORDER BY added_ts"
        )

    # --- investigations ----------------------------------------------------------------

    async def _ensure_column(self, table: str, column: str, decl: str) -> None:
        cols = await self._fetchall(f"PRAGMA table_info({table})")
        if not any(row["name"] == column for row in cols):
            await self._conn.execute(  # type: ignore[union-attr]
                f"ALTER TABLE {table} ADD COLUMN {column} {decl}"
            )

    async def investigation_add(
        self,
        actor_id: int,
        target: str,
        kind: str,
        report: str,
        findings: dict | None = None,
        report_hash: str | None = None,
    ) -> int:
        cur = await self._conn.execute(  # type: ignore[union-attr]
            "INSERT INTO investigations (ts, actor_id, target, kind, report, findings, report_hash) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                utcnow(),
                actor_id,
                target[:200],
                kind,
                report,
                json.dumps(findings, ensure_ascii=False, sort_keys=True) if findings else None,
                report_hash,
            ),
        )
        return int(cur.lastrowid)

    async def investigation_get(self, inv_id: int) -> aiosqlite.Row | None:
        return await self._fetchone("SELECT * FROM investigations WHERE id = ?", (inv_id,))

    async def investigations_recent(self, actor_id: int, limit: int = 15) -> list[aiosqlite.Row]:
        """Own cases plus every case other operators marked shared."""
        return await self._fetchall(
            "SELECT id, ts, target, kind, actor_id, shared FROM investigations "
            "WHERE actor_id = ? OR shared = 1 ORDER BY id DESC LIMIT ?",
            (actor_id, limit),
        )

    async def investigation_set_shared(self, inv_id: int, shared: bool) -> bool:
        cur = await self._conn.execute(  # type: ignore[union-attr]
            "UPDATE investigations SET shared = ? WHERE id = ?", (1 if shared else 0, inv_id)
        )
        await self._conn.commit()  # type: ignore[union-attr]
        return cur.rowcount > 0

    async def investigations_for_target(self, target: str, limit: int = 20) -> list[aiosqlite.Row]:
        """Saved cases whose target matches this identifier, with or without @."""
        raw = (target or "").strip()
        bare = raw.lstrip("@")
        forms = []
        for form in (raw, bare, f"@{bare}" if bare else ""):
            lowered = form.lower()
            if lowered and lowered not in forms:
                forms.append(lowered)
        if not forms:
            return []
        marks = ",".join("?" * len(forms))
        return await self._fetchall(
            f"SELECT id, ts, target, kind, actor_id, shared FROM investigations "
            f"WHERE LOWER(target) IN ({marks}) OR LOWER(REPLACE(target, '@', '')) = ? "
            f"ORDER BY ts DESC LIMIT ?",
            (*forms, bare.lower(), limit),
        )

    async def investigation_previous(
        self, target: str, kind: str, before_id: int
    ) -> aiosqlite.Row | None:
        """The previous case for the same target — the diff baseline for /case."""
        return await self._fetchone(
            "SELECT * FROM investigations WHERE LOWER(target) = LOWER(?) AND kind = ? "
            "AND id < ? ORDER BY id DESC LIMIT 1",
            (target, kind, before_id),
        )

    # --- re-check watches ------------------------------------------------------------------

    async def recheck_add(self, owner_id: int, chat_id: int, username: str) -> bool:
        cur = await self._conn.execute(  # type: ignore[union-attr]
            "INSERT OR IGNORE INTO recheck_watches (owner_id, chat_id, username, created_ts) "
            "VALUES (?, ?, ?, ?)",
            (owner_id, chat_id, username.lower(), utcnow()),
        )
        return cur.rowcount > 0

    async def recheck_remove(self, owner_id: int, username: str) -> bool:
        cur = await self._conn.execute(  # type: ignore[union-attr]
            "DELETE FROM recheck_watches WHERE owner_id = ? AND username = ?",
            (owner_id, username.lower()),
        )
        return cur.rowcount > 0

    async def recheck_list(self, owner_id: int) -> list[aiosqlite.Row]:
        return await self._fetchall(
            "SELECT * FROM recheck_watches WHERE owner_id = ? ORDER BY created_ts", (owner_id,)
        )

    async def recheck_all(self) -> list[aiosqlite.Row]:
        return await self._fetchall("SELECT * FROM recheck_watches ORDER BY id")

    async def recheck_update(self, watch_id: int, sites: list[str]) -> None:
        await self._conn.execute(  # type: ignore[union-attr]
            "UPDATE recheck_watches SET sites = ?, last_run_ts = ? WHERE id = ?",
            (json.dumps(sorted(sites)), utcnow(), watch_id),
        )

    # --- messages: full-text search & retention ---------------------------------------------

    async def search_messages(
        self, query: str, chat_id: int | None = None, limit: int = 15
    ) -> list[aiosqlite.Row]:
        match = _fts_query(query)
        if match is None:
            return []
        sql = """SELECT m.chat_id, m.message_id, m.user_id, m.ts, m.edited_ts, m.text,
                       c.title AS chat_title, c.username AS chat_username,
                       u.first_name, u.last_name, u.username
                FROM messages_fts
                JOIN messages m ON m.rowid = messages_fts.rowid
                JOIN chats c ON c.id = m.chat_id
                LEFT JOIN users u ON u.id = m.user_id
                WHERE messages_fts MATCH ?"""
        params: list = [match]
        if chat_id is not None:
            sql += " AND m.chat_id = ?"
            params.append(chat_id)
        sql += " ORDER BY m.ts DESC LIMIT ?"
        params.append(limit)
        return await self._fetchall(sql, tuple(params))

    async def purge_messages(self, days: int) -> int:
        cur = await self._conn.execute(  # type: ignore[union-attr]
            "DELETE FROM messages WHERE ts < ?", (_days_ago(days),)
        )
        return cur.rowcount

    # --- batched analytics -----------------------------------------------------------------

    async def member_count_changes(self, since_iso: str) -> list[aiosqlite.Row]:
        """One query for every monitored chat whose count moved since `since_iso`."""
        return await self._fetchall(
            """SELECT c.chat_id, ch.title, ch.username, ch.type,
                      (SELECT x.count FROM chat_counts x WHERE x.chat_id = c.chat_id AND x.ts >= ?
                       ORDER BY x.ts ASC LIMIT 1) AS oldest,
                      (SELECT x.count FROM chat_counts x WHERE x.chat_id = c.chat_id AND x.ts >= ?
                       ORDER BY x.ts DESC LIMIT 1) AS newest
               FROM chat_counts c JOIN chats ch ON ch.id = c.chat_id
               WHERE c.ts >= ? AND ch.bot_in_chat = 1
               GROUP BY c.chat_id HAVING COUNT(*) >= 2""",
            (since_iso, since_iso, since_iso),
        )

    async def export_memberships(self) -> list[aiosqlite.Row]:
        return await self._fetchall(
            """SELECT m.user_id, m.chat_id, m.status, m.msg_count,
                      u.first_name, u.last_name, u.username,
                      c.title AS chat_title, c.username AS chat_username, c.type AS chat_type
               FROM chat_members m
               LEFT JOIN users u ON u.id = m.user_id
               JOIN chats c ON c.id = m.chat_id"""
        )

    # --- media fingerprints -----------------------------------------------------------

    async def set_user_photo(self, user_id: int, phash: str) -> None:
        await self._conn.execute(  # type: ignore[union-attr]
            "INSERT INTO user_photos (user_id, phash, ts) VALUES (?, ?, ?) "
            "ON CONFLICT(user_id) DO UPDATE SET phash = excluded.phash, ts = excluded.ts",
            (user_id, phash, utcnow()),
        )

    async def get_user_photo(self, user_id: int) -> aiosqlite.Row | None:
        return await self._fetchone("SELECT * FROM user_photos WHERE user_id = ?", (user_id,))

    async def all_user_photos(self) -> list[aiosqlite.Row]:
        return await self._fetchall("SELECT user_id, phash, ts FROM user_photos ORDER BY ts DESC")

    # --- public channel posts (t.me/s, no account) -------------------------------------

    async def public_posts_add(self, handle: str, posts: list[dict]) -> int:
        handle = (handle or "").strip().lstrip("@").lower()
        inserted = 0
        for post in posts or []:
            cur = await self._conn.execute(  # type: ignore[union-attr]
                "INSERT OR IGNORE INTO public_posts (handle, post_id, ts, text, url) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    handle,
                    int(post["post_id"]),
                    post.get("ts"),
                    (post.get("text") or "")[:4000],
                    post.get("url"),
                ),
            )
            inserted += max(0, cur.rowcount)
        return inserted

    async def public_posts_recent(self, handle: str, limit: int = 5) -> list[aiosqlite.Row]:
        return await self._fetchall(
            "SELECT handle, post_id, ts, text, url FROM public_posts "
            "WHERE handle = ? ORDER BY post_id DESC LIMIT ?",
            ((handle or "").strip().lstrip("@").lower(), limit),
        )

    async def public_posts_count(self, handle: str) -> int:
        row = await self._fetchone(
            "SELECT COUNT(*) AS c FROM public_posts WHERE handle = ?",
            ((handle or "").strip().lstrip("@").lower(),),
        )
        return int(row["c"]) if row else 0

    async def search_public_posts(self, query: str, limit: int = 5) -> list[aiosqlite.Row]:
        escaped = (
            (query or "").replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        )
        return await self._fetchall(
            "SELECT handle, post_id, ts, text, url FROM public_posts "
            "WHERE text LIKE ? ESCAPE '\\' ORDER BY post_id DESC LIMIT ?",
            (f"%{escaped}%", limit),
        )

    # --- entity / pivot graph -------------------------------------------------------------

    async def entity_upsert(self, kind: str, value: str, label: str | None = None) -> int | None:
        kind = (kind or "").strip().lower()
        value = (value or "").strip()
        if not kind or not value:
            return None
        now = utcnow()
        await self._conn.execute(  # type: ignore[union-attr]
            "INSERT INTO entities (kind, value, label, first_seen, last_seen) "
            "VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(kind, value) DO UPDATE SET last_seen = excluded.last_seen, "
            "label = COALESCE(excluded.label, entities.label)",
            (kind, value, label, now, now),
        )
        row = await self._fetchone(
            "SELECT id FROM entities WHERE kind = ? AND value = ?", (kind, value)
        )
        return int(row["id"]) if row else None

    async def entity_get(self, kind: str, value: str) -> aiosqlite.Row | None:
        return await self._fetchone(
            "SELECT * FROM entities WHERE kind = ? AND value = ?",
            ((kind or "").strip().lower(), (value or "").strip()),
        )

    async def entity_get_by_id(self, node_id: int) -> aiosqlite.Row | None:
        return await self._fetchone("SELECT * FROM entities WHERE id = ?", (node_id,))

    async def entity_link(
        self,
        from_id: int,
        to_id: int,
        relation: str,
        evidence: str,
        confidence: float,
    ) -> None:
        now = utcnow()
        await self._conn.execute(  # type: ignore[union-attr]
            "INSERT INTO entity_edges "
            "(from_id, to_id, relation, evidence, confidence, first_seen, last_seen) "
            "VALUES (?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(from_id, to_id, relation) DO UPDATE SET "
            "last_seen = excluded.last_seen, "
            "confidence = MAX(entity_edges.confidence, excluded.confidence), "
            "evidence = COALESCE(NULLIF(excluded.evidence, ''), entity_edges.evidence)",
            (from_id, to_id, relation, evidence, float(confidence), now, now),
        )

    async def entity_neighbours(self, node_id: int) -> list[aiosqlite.Row]:
        return await self._fetchall(
            """SELECT e.from_id, e.to_id, e.relation, e.confidence, e.evidence,
                      a.kind AS a_kind, a.value AS a_value, a.label AS a_label,
                      b.kind AS b_kind, b.value AS b_value, b.label AS b_label
               FROM entity_edges e
               JOIN entities a ON a.id = e.from_id
               JOIN entities b ON b.id = e.to_id
               WHERE e.from_id = ? OR e.to_id = ?""",
            (node_id, node_id),
        )

    async def entity_stats(self) -> dict[str, int]:
        nodes = await self._fetchone("SELECT COUNT(*) AS c FROM entities")
        edges = await self._fetchone("SELECT COUNT(*) AS c FROM entity_edges")
        return {
            "nodes": int(nodes["c"]) if nodes else 0,
            "edges": int(edges["c"]) if edges else 0,
        }

    # --- infrastructure watches ------------------------------------------------------------

    async def infra_watch_add(
        self, owner_id: int, chat_id: int, kind: str, target: str
    ) -> bool:
        cur = await self._conn.execute(  # type: ignore[union-attr]
            "INSERT OR IGNORE INTO infra_watches "
            "(owner_id, chat_id, kind, target, created_ts) VALUES (?, ?, ?, ?, ?)",
            (owner_id, chat_id, kind, target.lower(), utcnow()),
        )
        return cur.rowcount > 0

    async def infra_watch_remove(self, owner_id: int, kind: str, target: str) -> bool:
        cur = await self._conn.execute(  # type: ignore[union-attr]
            "DELETE FROM infra_watches WHERE owner_id = ? AND kind = ? AND target = ?",
            (owner_id, kind, target.lower()),
        )
        return cur.rowcount > 0

    async def infra_watch_list(self, owner_id: int) -> list[aiosqlite.Row]:
        return await self._fetchall(
            "SELECT * FROM infra_watches WHERE owner_id = ? ORDER BY created_ts", (owner_id,)
        )

    async def infra_watch_all(self) -> list[aiosqlite.Row]:
        return await self._fetchall("SELECT * FROM infra_watches ORDER BY id")

    async def infra_watch_update(self, watch_id: int, snapshot: dict) -> None:
        await self._conn.execute(  # type: ignore[union-attr]
            "UPDATE infra_watches SET snapshot = ?, last_run_ts = ? WHERE id = ?",
            (json.dumps(snapshot, ensure_ascii=False, sort_keys=True), utcnow(), watch_id),
        )

    # --- per-user message sample (content similarity) ---------------------------------------

    async def recent_user_messages(
        self, user_ids: list[int], per_user: int = 250
    ) -> list[aiosqlite.Row]:
        ids = [int(u) for u in user_ids if u is not None]
        if not ids:
            return []
        marks = ",".join("?" * len(ids))
        return await self._fetchall(
            f"""SELECT user_id, text, ts FROM (
                    SELECT user_id, text, ts,
                           ROW_NUMBER() OVER (PARTITION BY user_id ORDER BY ts DESC) AS rn
                    FROM messages
                    WHERE user_id IN ({marks}) AND text IS NOT NULL AND text <> ''
                ) WHERE rn <= ?""",
            (*ids, max(1, per_user)),
        )

    # --- erasure (GDPR-style right to be forgotten) -----------------------------------------

    async def forget_user(self, user_id: int) -> dict[str, int]:
        """Delete everything stored about one Telegram user. Returns row counts."""
        row = await self._fetchone("SELECT username FROM users WHERE id = ?", (user_id,))
        username = (row["username"] or "") if row else ""
        forms = [str(user_id)]
        if username:
            forms += [username.lower(), f"@{username.lower()}"]
        marks = ",".join("?" * len(forms))
        counts: dict[str, int] = {}

        async def run(sql: str, params: tuple) -> int:
            cur = await self._conn.execute(sql, params)  # type: ignore[union-attr]
            return max(0, cur.rowcount)

        counts["photos"] = await run("DELETE FROM user_photos WHERE user_id = ?", (user_id,))
        counts["sightings"] = await run("DELETE FROM chat_members WHERE user_id = ?", (user_id,))
        counts["messages"] = await run("DELETE FROM messages WHERE user_id = ?", (user_id,))
        counts["names"] = await run("DELETE FROM user_names WHERE user_id = ?", (user_id,))
        counts["watches"] = await run(
            "DELETE FROM watches WHERE kind = 'user' AND target_id = ?", (user_id,)
        )
        counts["cases"] = await run(
            f"DELETE FROM investigations WHERE LOWER(target) IN ({marks})", tuple(forms)
        )
        counts["rechecks"] = (
            await run("DELETE FROM recheck_watches WHERE username = ?", (username.lower(),))
            if username
            else 0
        )
        counts["entity_edges"] = await run(
            "DELETE FROM entity_edges WHERE from_id IN "
            "(SELECT id FROM entities WHERE kind = 'user' AND value = ?) "
            "OR to_id IN (SELECT id FROM entities WHERE kind = 'user' AND value = ?)",
            (str(user_id), str(user_id)),
        )
        counts["entity_nodes"] = await run(
            "DELETE FROM entities WHERE kind = 'user' AND value = ?", (str(user_id),)
        )
        counts["users"] = await run("DELETE FROM users WHERE id = ?", (user_id,))
        return counts

    async def forget_identifier(self, identifier: str) -> dict[str, int]:
        """Delete cases and graph nodes for a non-Telegram identifier."""
        ident = (identifier or "").strip().lower()
        counts: dict[str, int] = {}

        async def run(sql: str, params: tuple) -> int:
            cur = await self._conn.execute(sql, params)  # type: ignore[union-attr]
            return max(0, cur.rowcount)

        counts["cases"] = await run(
            "DELETE FROM investigations WHERE LOWER(target) = ?", (ident,)
        )
        counts["entity_edges"] = await run(
            "DELETE FROM entity_edges WHERE from_id IN "
            "(SELECT id FROM entities WHERE value = ?) "
            "OR to_id IN (SELECT id FROM entities WHERE value = ?)",
            (ident, ident),
        )
        counts["entity_nodes"] = await run("DELETE FROM entities WHERE value = ?", (ident,))
        return counts

    # --- dossier timeline ----------------------------------------------------------------

    async def user_timeline(self, user_id: int, limit: int = 60) -> list[dict]:
        """Chronological merge of names, sightings, posts and cases for one user."""
        events: list[dict] = []
        for r in await self._fetchall(
            "SELECT ts, first_name, last_name, username FROM user_names "
            "WHERE user_id = ? ORDER BY ts DESC LIMIT 20",
            (user_id,),
        ):
            events.append(
                {
                    "ts": r["ts"],
                    "kind": "name",
                    "first": r["first_name"],
                    "last": r["last_name"],
                    "username": r["username"],
                }
            )
        for r in await self._fetchall(
            """SELECT m.first_seen AS ts, m.status, m.last_seen,
                      c.id AS chat_id, c.title, c.username
               FROM chat_members m JOIN chats c ON c.id = m.chat_id
               WHERE m.user_id = ? ORDER BY m.first_seen DESC LIMIT 25""",
            (user_id,),
        ):
            events.append(
                {
                    "ts": r["ts"],
                    "kind": "sighting",
                    "status": r["status"],
                    "last_seen": r["last_seen"],
                    "chat_id": r["chat_id"],
                    "title": r["title"],
                    "username": r["username"],
                }
            )
        for r in await self._fetchall(
            "SELECT ts, chat_id, text FROM messages "
            "WHERE user_id = ? AND text IS NOT NULL ORDER BY ts DESC LIMIT 30",
            (user_id,),
        ):
            events.append(
                {"ts": r["ts"], "kind": "message", "chat_id": r["chat_id"], "text": r["text"]}
            )

        urow = await self._fetchone("SELECT username FROM users WHERE id = ?", (user_id,))
        forms = [str(user_id)]
        if urow and urow["username"]:
            forms += [urow["username"].lower(), f"@{urow['username'].lower()}"]
        marks = ",".join("?" * len(forms))
        for r in await self._fetchall(
            f"SELECT id, ts, kind, target FROM investigations "
            f"WHERE LOWER(target) IN ({marks}) ORDER BY ts DESC LIMIT 10",
            tuple(forms),
        ):
            events.append(
                {"ts": r["ts"], "kind": "case", "case_id": r["id"], "case_kind": r["kind"]}
            )

        events = [e for e in events if e.get("ts")]
        events.sort(key=lambda e: e["ts"], reverse=True)
        return events[:limit]

    # --- scan churn ----------------------------------------------------------------------

    async def chat_member_ids_before(self, chat_id: int, before_iso: str) -> set[int]:
        """Members last seen before a scan started — candidates for 'gone'."""
        rows = await self._fetchall(
            "SELECT user_id FROM chat_members WHERE chat_id = ? AND last_seen < ?",
            (chat_id, before_iso),
        )
        return {int(r["user_id"]) for r in rows}
