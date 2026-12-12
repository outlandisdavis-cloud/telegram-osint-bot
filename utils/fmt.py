"""HTML formatting and time helpers.

Every user-controlled string that ends up in a bot reply MUST go through esc().
The bot's default parse mode is HTML (set in main.py).
"""
from __future__ import annotations

import html
from datetime import datetime, timezone


def esc(value) -> str:
    """Escape a value for safe inclusion in HTML-formatted bot messages."""
    return html.escape(str(value if value is not None else ""), quote=False)


def display_name(first, last=None) -> str:
    parts = [p for p in (first, last) if p]
    return " ".join(parts) if parts else "(no name)"


def utcnow() -> str:
    """Current UTC time as a normalized ISO string (used across the DB)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def short_ts(iso: str | None) -> str:
    if not iso:
        return "—"
    return iso[:16].replace("T", " ")


def ago(iso: str | None, now: datetime | None = None) -> str:
    """Humanize an ISO timestamp as 'just now', '5m ago', '3d ago', ..."""
    if not iso:
        return "never"
    try:
        then = datetime.fromisoformat(iso)
    except ValueError:
        return "?"
    if then.tzinfo is None:
        then = then.replace(tzinfo=timezone.utc)
    now = now or datetime.now(timezone.utc)
    secs = max(0, int((now - then).total_seconds()))
    if secs < 60:
        return "just now"
    if secs < 3600:
        return f"{secs // 60}m ago"
    if secs < 86400:
        return f"{secs // 3600}h ago"
    if secs < 86400 * 30:
        return f"{secs // 86400}d ago"
    return f"{secs // (86400 * 30)}mo ago"


def user_ref(user_id: int | None, name: str) -> str:
    """Clickable reference to a user (renders with the client's local name)."""
    if user_id:
        return f'<a href="tg://user?id={user_id}">{esc(name)}</a>'
    return esc(name)


def chat_ref(title: str | None, username: str | None = None, chat_id: int | None = None) -> str:
    """Reference to a chat — a t.me link when public, plain title otherwise."""
    if username:
        return f'<a href="https://t.me/{esc(username)}">{esc(title or "@" + username)}</a>'
    return esc(title or f"chat {chat_id}")


# --- row helpers (sqlite3.Row variants) -------------------------------------

def row_user_ref(row) -> str:
    if row is None:
        return "(unknown user)"
    return user_ref(row["id"], display_name(row["first_name"], row["last_name"]))


def row_chat_ref(row) -> str:
    if row is None:
        return "(unknown chat)"
    return chat_ref(row["title"], row["username"], row["id"])


def clip(text: str, limit: int = 3900) -> str:
    """Truncate long HTML reports without cutting a tag in half."""
    if len(text) <= limit:
        return text
    cut = text[:limit]
    lt, gt = cut.rfind("<"), cut.rfind(">")
    if lt > gt:  # we're inside an unterminated tag
        cut = cut[:lt]
    return cut.rstrip() + "\n…"
