"""Resolve a command argument / reply into a known user or chat target."""
from __future__ import annotations

from dataclasses import dataclass

from aiogram.types import Message

from db import Database
from utils.fmt import display_name, esc, user_ref, chat_ref
from utils.parse import clean_username


@dataclass
class Target:
    kind: str          # "user" | "chat"
    id: int
    label: str         # formatted HTML reference
    row: object | None = None


def _user_label(row, user_id: int, first=None, last=None, username=None) -> str:
    if row is not None:
        name = display_name(row["first_name"], row["last_name"])
        uname = row["username"]
    else:
        name = display_name(first, last)
        uname = username
    label = user_ref(user_id, name)
    if uname:
        label += f" · @{esc(uname)}"
    return label


async def resolve_target(
    db: Database,
    args: str | None,
    reply: Message | None = None,
    *,
    current_chat=None,
) -> Target | None:
    """Resolve @username, numeric id, a reply, or the current chat into a Target.

    Resolution works against the bot's own database (what it has observed).
    Pass current_chat=message.chat for commands where "no args" means
    "the chat we're standing in" (/chatinfo, /watch, /unwatch).
    """
    if args:
        parts = args.strip().split()
        token = parts[0] if parts else ""

        if token and not token.lstrip("-").isdigit():
            uname = clean_username(token)
            if uname:
                row = await db.get_user_by_username(uname)
                if row is not None:
                    return Target("user", row["id"], _user_label(row, row["id"]), row)
                row = await db.get_chat_by_username(uname)
                if row is not None:
                    return Target(
                        "chat", row["id"], chat_ref(row["title"], row["username"], row["id"]), row
                    )
                if token.startswith("@"):
                    return None

        if token.lstrip("-").isdigit():
            tid = int(token)
            if tid < 0:
                row = await db.get_chat(tid)
                if row is not None:
                    return Target(
                        "chat", row["id"], chat_ref(row["title"], row["username"], row["id"]), row
                    )
                return None
            # positive id: user first, then a chat with that raw id,
            # then the -100-prefixed Bot API form (supergroups / channels)
            row = await db.get_user(tid)
            if row is not None:
                return Target("user", row["id"], _user_label(row, row["id"]), row)
            row = await db.get_chat(tid)
            if row is not None:
                return Target(
                    "chat", row["id"], chat_ref(row["title"], row["username"], row["id"]), row
                )
            row = await db.get_chat(int(f"-100{tid}"))
            if row is not None:
                return Target(
                    "chat", row["id"], chat_ref(row["title"], row["username"], row["id"]), row
                )
            return None

    if reply is not None and reply.from_user is not None:
        u = reply.from_user
        row = await db.get_user(u.id)
        return Target("user", u.id, _user_label(row, u.id, u.first_name, u.last_name, u.username), row)

    if current_chat is not None and current_chat.type in ("group", "supergroup", "channel"):
        row = await db.get_chat(current_chat.id)
        if row is not None:
            return Target("chat", row["id"], chat_ref(row["title"], row["username"], row["id"]), row)
        return Target(
            "chat", current_chat.id, chat_ref(current_chat.title, current_chat.username, current_chat.id)
        )

    return None
