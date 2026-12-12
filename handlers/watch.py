"""Monitoring & alerts: /watch, /unwatch, /watches."""
from __future__ import annotations

import config
from aiogram import Router
from aiogram.filters import Command, CommandObject
from aiogram.types import Message

from db import Database
from utils.fmt import chat_ref, short_ts, user_ref
from utils.resolve import resolve_target

router = Router(name="watch")

WATCH_USAGE = (
    "👁 <b>Usage</b>:\n"
    "  /watch &lt;@user | @chat | id&gt; — watch a user or chat\n"
    "  /watch (in a group, no args) — watch that group\n"
    "  /watch (replying to someone) — watch that user\n\n"
    "Alerts are delivered <b>to the chat where you ran /watch</b> "
    "(use it in PM with me to get DMs)."
)

USER_TRIGGERS = (
    "  • their name or @username changes\n"
    "  • they're seen in a new monitored chat\n"
    "  • they join / leave / get banned / become admin in a monitored chat"
)

CHAT_TRIGGERS = (
    f"  • member count changes (checked every {config.SNAPSHOT_INTERVAL_MIN} min)\n"
    "  • title or @username changes\n"
    "  • admins are added or removed\n"
    "  • I lose access to the chat"
)


def _watch_label(target) -> str:
    if target.kind == "user":
        return f"👤 user {target.label}"
    return f"💬 chat {target.label}"


@router.message(Command("watch"))
async def cmd_watch(message: Message, command: CommandObject, db: Database) -> None:
    user = message.from_user
    if user is None:
        await message.answer(
            "Anonymous admins can't own watches — message me in PM "
            "or use a named admin account."
        )
        return

    target = await resolve_target(db, command.args, message.reply_to_message, current_chat=message.chat)
    if target is None:
        await message.answer(WATCH_USAGE)
        return

    added = await db.watch_add(
        owner_id=user.id, dest_chat_id=message.chat.id, kind=target.kind, target_id=target.id
    )
    if not added:
        await message.answer(f"You're already watching {_watch_label(target)} — see /watches.")
        return

    where = "in this chat" if message.chat.type != "private" else "here in PM"
    triggers = USER_TRIGGERS if target.kind == "user" else CHAT_TRIGGERS
    await message.answer(
        f"✅ Now watching {_watch_label(target)}.\n"
        f"🔔 I'll alert you <b>{where}</b> when:\n{triggers}"
    )


@router.message(Command("unwatch"))
async def cmd_unwatch(message: Message, command: CommandObject, db: Database) -> None:
    user = message.from_user
    if user is None:
        return
    target = await resolve_target(db, command.args, message.reply_to_message, current_chat=message.chat)
    if target is None:
        await message.answer("🚫 <b>Usage</b>: /unwatch &lt;the same target you watched&gt;")
        return
    removed = await db.watch_remove(owner_id=user.id, kind=target.kind, target_id=target.id)
    if removed:
        await message.answer(f"🚫 Stopped watching {_watch_label(target)}.")
    else:
        await message.answer(f"You weren't watching {_watch_label(target)}. See /watches.")


@router.message(Command("watches"))
async def cmd_watches(message: Message, db: Database) -> None:
    user = message.from_user
    if user is None:
        return
    rows = await db.watch_list(owner_id=user.id)
    if not rows:
        await message.answer("No active watches. Use /watch to add one.")
        return

    lines = [f"👁 <b>Your watches ({len(rows)})</b>:"]
    for r in rows:
        if r["kind"] == "user":
            label = user_ref(r["target_id"], _name(r["t_first"], r["t_last"])) + (
                f" · @{r['t_username']}" if r["t_username"] else ""
            )
            icon = "👤"
        else:
            label = chat_ref(r["t_title"], r["t_chat_username"], r["target_id"])
            icon = "💬"
        lines.append(f"  {icon} {label} — since {short_ts(r['created_ts'])}")
    lines.append("\nRemove with /unwatch &lt;target&gt;. Alerts go to the chat where /watch was run.")
    await message.answer("\n".join(lines), disable_web_page_preview=True)


def _name(first, last) -> str:
    parts = [p for p in (first, last) if p]
    return " ".join(parts) if parts else "user"
