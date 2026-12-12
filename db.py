"""SQLite persistence layer (aiosqlite, WAL mode, autocommit).

Design notes:
- Everything the bot observes is timestamped with normalized ISO-UTC strings.
- "Sighting" (chat_members) is the core cross-reference primitive: it records
  that a user was observed in a chat. It is NOT a full member list — the Bot
  API cannot enumerate members; we only ever know who we have SEEN.
- user_names keeps a full history of profile names/usernames (classic OSINT:
  people rename themselves constantly).
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import aiosqlite

from db_ops import OpsMixin
from utils.fmt import display_name, utcnow

LOG = logging.getLogger("db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id           INTEGER PRIMARY KEY,
    is_bot       INTEGER NOT NULL DEFAULT 0,
    is_premium   INTEGER NOT NULL DEFAULT 0,
    username     TEXT,
    first_name   TEXT,
    last_name    TEXT,
    phone        TEXT,
    first_seen   TEXT NOT NULL,
    last_seen    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_names (
    user_id    INTEGER NOT NULL,
    ts         TEXT NOT NULL,
    first_name TEXT,
    last_name  TEXT,
    username   TEXT
);
CREATE INDEX IF NOT EXISTS idx_user_names_user ON user_names (user_id, ts);

CREATE TABLE IF NOT EXISTS chats (
    id              INTEGER PRIMARY KEY,
    type            TEXT NOT NULL,
    title           TEXT,
    username        TEXT,
    description     TEXT,
    member_count    INTEGER,
    member_count_ts TEXT,
    bot_in_chat     INTEGER NOT NULL DEFAULT 1,
    first_seen      TEXT NOT NULL,
    last_seen       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS chat_members (
    chat_id    INTEGER NOT NULL,
    user_id    INTEGER NOT NULL,
    status     TEXT,
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL,
    msg_count  INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (chat_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_chat_members_user ON chat_members (user_id);

CREATE TABLE IF NOT EXISTS messages (
    chat_id    INTEGER NOT NULL,
    message_id INTEGER NOT NULL,
    user_id    INTEGER,
    ts         TEXT NOT NULL,
    edited_ts  TEXT,
    text       TEXT,
    PRIMARY KEY (chat_id, message_id)
);
CREATE INDEX IF NOT EXISTS idx_messages_chat_ts ON messages (chat_id, ts);
CREATE INDEX IF NOT EXISTS idx_messages_user_ts ON messages (user_id, ts);

CREATE TABLE IF NOT EXISTS chat_counts (
    chat_id INTEGER NOT NULL,
    ts      TEXT NOT NULL,
    count   INTEGER NOT NULL,
    PRIMARY KEY (chat_id, ts)
);

CREATE TABLE IF NOT EXISTS watches (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id   INTEGER NOT NULL,
    chat_id    INTEGER NOT NULL,
    kind       TEXT NOT NULL,
    target_id  INTEGER NOT NULL,
    created_ts TEXT NOT NULL,
    UNIQUE (owner_id, kind, target_id)
);
"""


@dataclass
class NameChange:
    old_first: str | None
    old_last: str | None
    old_username: str | None
    new_first: str | None
    new_last: str | None
    new_username: str | None

    @property
    def old_display(self) -> str:
        return display_name(self.old_first, self.old_last)

    @property
    def new_display(self) -> str:
        return display_name(self.new_first, self.new_last)

    def text(self) -> str:
        parts = [f"{self.old_display} → {self.new_display}"]
        if self.old_username != self.new_username:
            parts.append(f"@{self.old_username or '—'} → @{self.new_username or '—'}")
        return " · ".join(parts)


@dataclass
class ChatChange:
    chat_id: int
    old_title: str | None
    old_username: str | None
    new_title: str | None
    new_username: str | None

    def text(self) -> str:
        parts = []
        if self.new_title and self.old_title != self.new_title:
            parts.append(f"“{self.old_title or '—'}” → “{self.new_title}”")
        if self.old_username != self.new_username:
            parts.append(f"@{self.old_username or '—'} → @{self.new_username or '—'}")
        return " · ".join(parts)


class Database(OpsMixin):
    def __init__(self, path: str):
        self._path = path
        self._conn: aiosqlite.Connection | None = None

    # --- lifecycle -------------------------------------------------------------

    async def init(self) -> None:
        self._conn = await aiosqlite.connect(self._path, isolation_level=None)
        self._conn.row_factory = aiosqlite.Row
        await self._conn.execute("PRAGMA journal_mode=WAL")
        await self._conn.executescript(SCHEMA)
        await self._init_ops()

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    async def _fetchone(self, sql: str, params: tuple = ()) -> aiosqlite.Row | None:
        cur = await self._conn.execute(sql, params)  # type: ignore[union-attr]
        return await cur.fetchone()

    async def _fetchall(self, sql: str, params: tuple = ()) -> list[aiosqlite.Row]:
        cur = await self._conn.execute(sql, params)  # type: ignore[union-attr]
        return await cur.fetchall()

    async def _count(self, table: str, where: str = "1=1", params: tuple = ()) -> int:
        row = await self._fetchone(f"SELECT COUNT(*) AS c FROM {table} WHERE {where}", params)
        return int(row["c"]) if row else 0

    # --- users -----------------------------------------------------------------

    async def upsert_user(
        self,
        user_id: int,
        *,
        first_name: str | None = None,
        last_name: str | None = None,
        username: str | None = None,
        is_bot: bool = False,
        is_premium: bool = False,
        phone: str | None = None,
        now: str | None = None,
    ) -> NameChange | None:
        """Create or refresh a user. Returns a NameChange if the profile changed."""
        now = now or utcnow()
        row = await self._fetchone(
            "SELECT first_name, last_name, username, phone, is_premium FROM users WHERE id = ?",
            (user_id,),
        )
        if row is None:
            await self._conn.execute(  # type: ignore[union-attr]
                """INSERT INTO users
                   (id, is_bot, is_premium, username, first_name, last_name, phone, first_seen, last_seen)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (user_id, int(is_bot), int(is_premium), username, first_name, last_name, phone, now, now),
            )
            await self._conn.execute(  # type: ignore[union-attr]
                "INSERT INTO user_names (user_id, ts, first_name, last_name, username) VALUES (?, ?, ?, ?, ?)",
                (user_id, now, first_name, last_name, username),
            )
            return None

        old = (row["first_name"], row["last_name"], row["username"])
        new = (first_name, last_name, username)
        sets, params = ["last_seen = ?"], [now]
        if phone and not row["phone"]:
            sets.append("phone = ?")
            params.append(phone)
        if int(is_premium) != int(row["is_premium"]):
            sets.append("is_premium = ?")
            params.append(int(is_premium))
        if old != new:
            sets += ["first_name = ?", "last_name = ?", "username = ?"]
            params += [first_name, last_name, username]
            await self._conn.execute(  # type: ignore[union-attr]
                "INSERT INTO user_names (user_id, ts, first_name, last_name, username) VALUES (?, ?, ?, ?, ?)",
                (user_id, now, first_name, last_name, username),
            )
        params.append(user_id)
        await self._conn.execute(  # type: ignore[union-attr]
            f"UPDATE users SET {', '.join(sets)} WHERE id = ?", params
        )
        if old != new:
            return NameChange(*old, *new)
        return None

    async def get_user(self, user_id: int) -> aiosqlite.Row | None:
        return await self._fetchone("SELECT * FROM users WHERE id = ?", (user_id,))

    async def get_user_by_phone(self, phone: str) -> aiosqlite.Row | None:
        """Look a user up by the phone number a contact import revealed."""
        digits = "".join(c for c in (phone or "") if c.isdigit())
        if not digits:
            return None
        return await self._fetchone(
            "SELECT * FROM users WHERE phone IS NOT NULL "
            "AND REPLACE(REPLACE(REPLACE(phone, '+', ''), ' ', ''), '-', '') = ?",
            (digits,),
        )

    async def get_user_by_username(self, username: str) -> aiosqlite.Row | None:
        if not username:
            return None
        return await self._fetchone(
            "SELECT * FROM users WHERE username IS NOT NULL AND LOWER(username) = LOWER(?)",
            (username.lstrip("@"),),
        )

    async def name_history(self, user_id: int, limit: int = 10) -> list[aiosqlite.Row]:
        return await self._fetchall(
            "SELECT ts, first_name, last_name, username FROM user_names WHERE user_id = ? ORDER BY ts DESC LIMIT ?",
            (user_id, limit),
        )

    # --- chats -----------------------------------------------------------------

    async def upsert_chat(
        self,
        chat_id: int,
        chat_type: str,
        *,
        title: str | None = None,
        username: str | None = None,
        description: str | None = None,
        now: str | None = None,
    ) -> ChatChange | None:
        """Create or refresh a chat. Returns a ChatChange if title/@username changed."""
        now = now or utcnow()
        row = await self._fetchone(
            "SELECT title, username, description FROM chats WHERE id = ?", (chat_id,)
        )
        if row is None:
            await self._conn.execute(  # type: ignore[union-attr]
                """INSERT INTO chats
                   (id, type, title, username, description, bot_in_chat, first_seen, last_seen)
                   VALUES (?, ?, ?, ?, ?, 1, ?, ?)""",
                (chat_id, chat_type, title, username, description, now, now),
            )
            return None

        old = (row["title"], row["username"])
        new_title = title if title is not None else row["title"]
        new_username = username if username is not None else row["username"]
        sets, params = ["last_seen = ?"], [now]
        if description is not None and description != row["description"]:
            sets.append("description = ?")
            params.append(description)
        if (new_title, new_username) != old:
            sets += ["title = ?", "username = ?"]
            params += [new_title, new_username]
        params.append(chat_id)
        await self._conn.execute(  # type: ignore[union-attr]
            f"UPDATE chats SET {', '.join(sets)} WHERE id = ?", params
        )
        if (new_title, new_username) != old:
            return ChatChange(chat_id, old[0], old[1], new_title, new_username)
        return None

    async def get_chat(self, chat_id: int) -> aiosqlite.Row | None:
        return await self._fetchone("SELECT * FROM chats WHERE id = ?", (chat_id,))

    async def get_chat_by_username(self, username: str) -> aiosqlite.Row | None:
        if not username:
            return None
        return await self._fetchone(
            "SELECT * FROM chats WHERE username IS NOT NULL AND LOWER(username) = LOWER(?)",
            (username.lstrip("@"),),
        )

    async def set_bot_in_chat(self, chat_id: int, in_chat: bool) -> None:
        await self._conn.execute(  # type: ignore[union-attr]
            "UPDATE chats SET bot_in_chat = ? WHERE id = ?", (int(in_chat), chat_id)
        )

    async def chats_with_bot(self) -> list[aiosqlite.Row]:
        return await self._fetchall(
            "SELECT id, title, username, type FROM chats WHERE bot_in_chat = 1 ORDER BY id"
        )

    async def record_member_count(self, chat_id: int, count: int, now: str | None = None) -> int | None:
        """Store a member-count snapshot. Returns the previous count (None if unknown)."""
        now = now or utcnow()
        row = await self._fetchone("SELECT member_count FROM chats WHERE id = ?", (chat_id,))
        prev = int(row["member_count"]) if row and row["member_count"] is not None else None
        await self._conn.execute(  # type: ignore[union-attr]
            "UPDATE chats SET member_count = ?, member_count_ts = ? WHERE id = ?",
            (count, now, chat_id),
        )
        await self._conn.execute(  # type: ignore[union-attr]
            "INSERT OR REPLACE INTO chat_counts (chat_id, ts, count) VALUES (?, ?, ?)",
            (chat_id, now, count),
        )
        return prev

    async def member_count_history(self, chat_id: int, limit: int = 10) -> list[aiosqlite.Row]:
        return await self._fetchall(
            "SELECT ts, count FROM chat_counts WHERE chat_id = ? ORDER BY ts DESC LIMIT ?",
            (chat_id, limit),
        )

    # --- sightings (the cross-reference primitive) -------------------------------

    async def record_sighting(
        self,
        chat_id: int,
        user_id: int,
        *,
        status: str | None = None,
        revive: bool = False,
        now: str | None = None,
    ) -> tuple[bool, str | None]:
        """Record that user was seen in chat.

        Returns (first_sight, previous_status).
        With status=None an existing membership status is preserved;
        revive=True flips a left/kicked member back to 'member' (they posted).
        """
        now = now or utcnow()
        row = await self._fetchone(
            "SELECT status FROM chat_members WHERE chat_id = ? AND user_id = ?",
            (chat_id, user_id),
        )
        if row is None:
            await self._conn.execute(  # type: ignore[union-attr]
                "INSERT INTO chat_members (chat_id, user_id, status, first_seen, last_seen) VALUES (?, ?, ?, ?, ?)",
                (chat_id, user_id, status or "member", now, now),
            )
            return True, None

        prev = row["status"]
        new_status = status
        if new_status is None and revive and prev in ("left", "kicked"):
            new_status = "member"
        sets, params = ["last_seen = ?"], [now]
        if new_status is not None and new_status != prev:
            sets.append("status = ?")
            params.append(new_status)
        params += [chat_id, user_id]
        await self._conn.execute(  # type: ignore[union-attr]
            f"UPDATE chat_members SET {', '.join(sets)} WHERE chat_id = ? AND user_id = ?", params
        )
        return False, prev

    async def bump_msg_count(self, chat_id: int, user_id: int) -> None:
        await self._conn.execute(  # type: ignore[union-attr]
            "UPDATE chat_members SET msg_count = msg_count + 1 WHERE chat_id = ? AND user_id = ?",
            (chat_id, user_id),
        )

    async def user_chats(self, user_id: int, limit: int = 20) -> list[aiosqlite.Row]:
        return await self._fetchall(
            """SELECT c.id, c.title, c.username, c.type,
                      m.status, m.msg_count, m.first_seen AS member_since, m.last_seen AS last_seen
               FROM chat_members m JOIN chats c ON c.id = m.chat_id
               WHERE m.user_id = ?
               ORDER BY m.last_seen DESC LIMIT ?""",
            (user_id, limit),
        )

    async def common_chats(self, user_a: int, user_b: int) -> list[aiosqlite.Row]:
        return await self._fetchall(
            """SELECT c.id, c.title, c.username, c.type,
                      a.status AS status_a, a.last_seen AS last_seen_a,
                      b.status AS status_b, b.last_seen AS last_seen_b
               FROM chat_members a
               JOIN chat_members b ON b.chat_id = a.chat_id
               JOIN chats c ON c.id = a.chat_id
               WHERE a.user_id = ? AND b.user_id = ?
               ORDER BY a.last_seen DESC""",
            (user_a, user_b),
        )

    async def overlap(self, chat_a: int, chat_b: int, limit: int = 40) -> list[aiosqlite.Row]:
        return await self._fetchall(
            """SELECT u.id, u.first_name, u.last_name, u.username,
                      a.msg_count AS msgs_a, a.status AS status_a,
                      b.msg_count AS msgs_b, b.status AS status_b
               FROM chat_members a
               JOIN chat_members b ON b.user_id = a.user_id
               JOIN users u ON u.id = a.user_id
               WHERE a.chat_id = ? AND b.chat_id = ?
               ORDER BY (a.msg_count + b.msg_count) DESC
               LIMIT ?""",
            (chat_a, chat_b, limit),
        )

    # --- messages ----------------------------------------------------------------

    async def record_message(
        self, chat_id: int, message_id: int, user_id: int | None, ts: str, text: str | None
    ) -> None:
        await self._conn.execute(  # type: ignore[union-attr]
            """INSERT OR IGNORE INTO messages (chat_id, message_id, user_id, ts, text)
               VALUES (?, ?, ?, ?, ?)""",
            (chat_id, message_id, user_id, ts, text),
        )

    async def mark_edited(
        self, chat_id: int, message_id: int, edited_ts: str, text: str | None
    ) -> None:
        cur = await self._conn.execute(  # type: ignore[union-attr]
            "UPDATE messages SET edited_ts = ?, text = COALESCE(?, text) WHERE chat_id = ? AND message_id = ?",
            (edited_ts, text, chat_id, message_id),
        )
        if cur.rowcount == 0:
            await self.record_message(chat_id, message_id, None, edited_ts, text)

    async def top_posters(self, chat_id: int, days: int = 30, limit: int = 10) -> list[aiosqlite.Row]:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
        return await self._fetchall(
            """SELECT u.id, u.first_name, u.last_name, u.username,
                      COUNT(*) AS cnt, MAX(m.ts) AS last_ts
               FROM messages m JOIN users u ON u.id = m.user_id
               WHERE m.chat_id = ? AND m.ts >= ?
               GROUP BY m.user_id ORDER BY cnt DESC LIMIT ?""",
            (chat_id, cutoff, limit),
        )

    async def chat_stats(self, chat_id: int) -> dict[str, int]:
        msgs = await self._count("messages", "chat_id = ?", (chat_id,))
        anon = await self._count("messages", "chat_id = ? AND user_id IS NULL", (chat_id,))
        seen = await self._count("chat_members", "chat_id = ?", (chat_id,))
        deleted = await self._fetchone(
            """SELECT COUNT(*) AS c FROM chat_members m
               JOIN users u ON u.id = m.user_id
               WHERE m.chat_id = ? AND u.first_name = 'Deleted Account'""",
            (chat_id,),
        )
        return {
            "msgs": msgs,
            "anon": anon,
            "seen": seen,
            "deleted": int(deleted["c"]) if deleted else 0,
        }

    # --- watches ------------------------------------------------------------------

    async def watch_add(self, owner_id: int, dest_chat_id: int, kind: str, target_id: int) -> bool:
        now = utcnow()
        cur = await self._conn.execute(  # type: ignore[union-attr]
            "INSERT OR IGNORE INTO watches (owner_id, chat_id, kind, target_id, created_ts) VALUES (?, ?, ?, ?, ?)",
            (owner_id, dest_chat_id, kind, target_id, now),
        )
        return cur.rowcount > 0

    async def watch_remove(self, owner_id: int, kind: str, target_id: int) -> bool:
        cur = await self._conn.execute(  # type: ignore[union-attr]
            "DELETE FROM watches WHERE owner_id = ? AND kind = ? AND target_id = ?",
            (owner_id, kind, target_id),
        )
        return cur.rowcount > 0

    async def watch_list(self, owner_id: int) -> list[aiosqlite.Row]:
        return await self._fetchall(
            """SELECT w.*, u.first_name AS t_first, u.last_name AS t_last, u.username AS t_username,
                      c.title AS t_title, c.username AS t_chat_username
               FROM watches w
               LEFT JOIN users u ON w.kind = 'user' AND u.id = w.target_id
               LEFT JOIN chats c ON w.kind = 'chat' AND c.id = w.target_id
               WHERE w.owner_id = ?
               ORDER BY w.created_ts""",
            (owner_id,),
        )

    async def watches_for_user(self, user_id: int) -> list[aiosqlite.Row]:
        return await self._fetchall(
            "SELECT * FROM watches WHERE kind = 'user' AND target_id = ?", (user_id,)
        )

    async def watches_for_chat(self, chat_id: int) -> list[aiosqlite.Row]:
        return await self._fetchall(
            "SELECT * FROM watches WHERE kind = 'chat' AND target_id = ?", (chat_id,)
        )

    async def drop_watches_for_destination(self, dest_chat_id: int) -> None:
        """Owner blocked the bot — remove their watches (alerts are undeliverable)."""
        cur = await self._conn.execute(  # type: ignore[union-attr]
            "DELETE FROM watches WHERE chat_id = ?", (dest_chat_id,)
        )
        if cur.rowcount:
            LOG.info("dropped %d watches (destination %s unreachable)", cur.rowcount, dest_chat_id)

    # --- global stats ---------------------------------------------------------------

    async def stats(self) -> dict[str, int]:
        return {
            "users": await self._count("users"),
            "bots": await self._count("users", "is_bot = 1"),
            "groups": await self._count("chats", "type IN ('group', 'supergroup')"),
            "channels": await self._count("chats", "type = 'channel'"),
            "active_chats": await self._count("chats", "bot_in_chat = 1"),
            "messages": await self._count("messages"),
            "sightings": await self._count("chat_members"),
            "watches": await self._count("watches"),
        }

    # --- intel: similarity & connectivity -------------------------------------------

    async def similar_users(self, user_id: int, limit: int = 15) -> list[aiosqlite.Row]:
        """Users sharing monitored chats with the target, ordered by shared count.

        Row fields: id/first_name/last_name/username (the OTHER user),
        shared (chats in common), total_a (target's chats), total_b (other's chats).
        Jaccard = shared / (total_a + total_b - shared) — compute in the caller.
        """
        return await self._fetchall(
            """SELECT m2.user_id AS id, u.first_name, u.last_name, u.username,
                      COUNT(*) AS shared,
                      (SELECT COUNT(*) FROM chat_members WHERE user_id = ?) AS total_a,
                      (SELECT COUNT(DISTINCT chat_id)
                       FROM chat_members WHERE user_id = m2.user_id) AS total_b
               FROM chat_members m1
               JOIN chat_members m2 ON m2.chat_id = m1.chat_id AND m2.user_id != m1.user_id
               JOIN users u ON u.id = m2.user_id
               WHERE m1.user_id = ?
               GROUP BY m2.user_id
               ORDER BY shared DESC, total_b ASC
               LIMIT ?""",
            (user_id, user_id, limit),
        )

    async def most_connected(self, limit: int = 15) -> list[aiosqlite.Row]:
        """Users seen in the most distinct chats — community 'bridges'."""
        return await self._fetchall(
            """SELECT u.id, u.first_name, u.last_name, u.username,
                      COUNT(DISTINCT m.chat_id) AS chats, SUM(m.msg_count) AS msgs
               FROM chat_members m JOIN users u ON u.id = m.user_id
               GROUP BY m.user_id ORDER BY chats DESC, msgs DESC LIMIT ?""",
            (limit,),
        )

    async def active_posters(self, since_iso: str, limit: int = 10) -> list[aiosqlite.Row]:
        """Global posting leaderboard across all monitored chats since a timestamp."""
        return await self._fetchall(
            """SELECT u.id, u.first_name, u.last_name, u.username,
                      COUNT(*) AS cnt, COUNT(DISTINCT m.chat_id) AS chats
               FROM messages m JOIN users u ON u.id = m.user_id
               WHERE m.ts >= ? AND m.user_id IS NOT NULL
               GROUP BY m.user_id ORDER BY cnt DESC LIMIT ?""",
            (since_iso, limit),
        )

    async def _search_like(
        self, query: str, chat_id: int | None = None, limit: int = 15
    ) -> list[aiosqlite.Row]:
        """Case-insensitive substring search over stored message text."""
        escaped = (
            (query or "").replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        )
        pattern = f"%{escaped}%"
        sql = """SELECT m.chat_id, m.message_id, m.user_id, m.ts, m.edited_ts, m.text,
                       c.title AS chat_title, c.username AS chat_username,
                       u.first_name, u.last_name, u.username
                FROM messages m
                JOIN chats c ON c.id = m.chat_id
                LEFT JOIN users u ON u.id = m.user_id
                WHERE m.text LIKE ? ESCAPE '\\'"""
        params: list = [pattern]
        if chat_id is not None:
            sql += " AND m.chat_id = ?"
            params.append(chat_id)
        sql += " ORDER BY m.ts DESC LIMIT ?"
        params.append(limit)
        return await self._fetchall(sql, tuple(params))

    # --- export (CSV sources) ---------------------------------------------------------

    async def export_users(self) -> list[aiosqlite.Row]:
        return await self._fetchall(
            """SELECT u.id, u.is_bot, u.is_premium, u.username, u.first_name, u.last_name,
                      u.phone, u.first_seen, u.last_seen,
                      (SELECT COUNT(*) FROM chat_members m WHERE m.user_id = u.id) AS chats_seen
               FROM users u ORDER BY u.last_seen DESC"""
        )

    async def export_chats(self) -> list[aiosqlite.Row]:
        return await self._fetchall(
            """SELECT id, type, title, username, description, member_count,
                      member_count_ts, bot_in_chat, first_seen, last_seen
               FROM chats ORDER BY id"""
        )

    async def export_members(self, chat_id: int) -> list[aiosqlite.Row]:
        return await self._fetchall(
            """SELECT m.user_id, u.first_name, u.last_name, u.username, m.status,
                      m.msg_count, m.first_seen, m.last_seen
               FROM chat_members m LEFT JOIN users u ON u.id = m.user_id
               WHERE m.chat_id = ? ORDER BY m.msg_count DESC, m.last_seen DESC""",
            (chat_id,),
        )

    async def export_messages(
        self, chat_id: int | None = None, cap: int = 50_000
    ) -> list[aiosqlite.Row]:
        """Newest-first message metadata/text, optionally limited to one chat."""
        sql = """SELECT m.chat_id, c.title AS chat_title, m.message_id, m.user_id,
                        u.first_name, u.username, m.ts, m.edited_ts, m.text
                 FROM messages m
                 JOIN chats c ON c.id = m.chat_id
                 LEFT JOIN users u ON u.id = m.user_id"""
        params: tuple = ()
        if chat_id is not None:
            sql += " WHERE m.chat_id = ?"
            params = (chat_id,)
        sql += " ORDER BY m.ts DESC LIMIT ?"
        return await self._fetchall(sql, (*params, cap))

    # --- digest roll-ups ----------------------------------------------------------------

    async def new_users_since(self, since_iso: str, limit: int = 10) -> list[aiosqlite.Row]:
        return await self._fetchall(
            """SELECT id, username, first_name, last_name, is_bot, first_seen
               FROM users WHERE first_seen >= ?
               ORDER BY first_seen DESC LIMIT ?""",
            (since_iso, limit),
        )

    async def renames_since(self, since_iso: str, limit: int = 10) -> list[aiosqlite.Row]:
        """Profile changes (name/username) since a timestamp, with the previous value."""
        return await self._fetchall(
            """SELECT un.user_id, un.ts, un.first_name, un.last_name, un.username,
                      (SELECT x.first_name || ' ' || COALESCE(x.last_name, '')
                       FROM user_names x
                       WHERE x.user_id = un.user_id AND x.ts < un.ts
                       ORDER BY x.ts DESC LIMIT 1) AS old_name,
                      (SELECT x.username FROM user_names x
                       WHERE x.user_id = un.user_id AND x.ts < un.ts
                       ORDER BY x.ts DESC LIMIT 1) AS old_username
               FROM user_names un
               WHERE un.ts >= ?
                 AND EXISTS (SELECT 1 FROM user_names x
                             WHERE x.user_id = un.user_id AND x.ts < un.ts)
               ORDER BY un.ts DESC LIMIT ?""",
            (since_iso, limit),
        )

    async def new_sightings_since(
        self, since_iso: str, limit: int = 10
    ) -> list[aiosqlite.Row]:
        return await self._fetchall(
            """SELECT m.first_seen, c.title AS chat_title, c.username AS chat_username,
                      u.id AS user_id, u.first_name, u.last_name, u.username
               FROM chat_members m
               JOIN chats c ON c.id = m.chat_id
               JOIN users u ON u.id = m.user_id
               WHERE m.first_seen >= ?
               ORDER BY m.first_seen DESC LIMIT ?""",
            (since_iso, limit),
        )

    async def new_chats_since(self, since_iso: str, limit: int = 10) -> list[aiosqlite.Row]:
        return await self._fetchall(
            """SELECT id, type, title, username, first_seen
               FROM chats WHERE first_seen >= ?
               ORDER BY first_seen DESC LIMIT ?""",
            (since_iso, limit),
        )
