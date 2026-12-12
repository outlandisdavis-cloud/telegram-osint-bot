"""Group / channel analysis: /chatinfo."""
from __future__ import annotations

from aiogram import Bot, Router
from aiogram.exceptions import TelegramBadRequest, TelegramForbiddenError, TelegramNotFound
from aiogram.filters import Command, CommandObject
from aiogram.types import Message

from db import Database
from utils.fmt import (
    ago,
    clip,
    display_name,
    esc,
    short_ts,
    user_ref,
)
from utils.resolve import resolve_target

router = Router(name="chatinfo")

CHATINFO_USAGE = (
    "📊 <b>Usage</b>: /chatinfo &lt;@chat | id&gt; — with no arguments "
    "it analyzes the chat you're standing in.\n\n"
    "I only know chats I'm a member of (admin, ideally). "
    "Member counts are refreshed every snapshot interval (see .env)."
)

UNREACHABLE = (TelegramBadRequest, TelegramNotFound, TelegramForbiddenError)


@router.message(Command("chatinfo"))
async def cmd_chatinfo(message: Message, command: CommandObject, db: Database, bot: Bot) -> None:
    target = await resolve_target(db, command.args, message.reply_to_message, current_chat=message.chat)
    if target is None:
        await message.answer(CHATINFO_USAGE)
        return
    if target.kind == "user":
        await message.answer("That target is a user — use /whois for users.")
        return
    report = await build_chat_report(db, bot, target.id)
    await message.answer(report, disable_web_page_preview=True)


async def build_chat_report(db: Database, bot: Bot, chat_id: int) -> str:
    row = await db.get_chat(chat_id)
    lines: list[str] = []

    title = (row["title"] if row else None) or (row["username"] if row else None) or f"chat {chat_id}"
    kind = (row["type"] if row else None) or "chat"
    icon = "📢" if kind == "channel" else "👥"
    head = f"{icon} <b>{esc(title)}</b>"
    if row and row["username"]:
        head += f' · <a href="https://t.me/{esc(row["username"])}">@{esc(row["username"])}</a>'
    lines.append(head)
    lines.append(f"🆔 <code>{chat_id}</code> · {esc(kind)}")

    # --- live data (requires the bot to still be in the chat) ---
    live_ok = True
    try:
        full = await bot.get_chat(chat_id)
        try:
            count = await bot.get_chat_member_count(chat_id)
            lines.append(f"👥 <b>Members</b>: {count:,} (live)")
        except UNREACHABLE:
            pass
        if full.description:
            lines.append(f"📝 {esc(full.description[:200])}")
        if full.invite_link:
            lines.append(f"🔗 {esc(full.invite_link)}")
        try:
            admins = await bot.get_chat_administrators(chat_id)
            if admins:
                parts = []
                for a in admins[:12]:
                    who = user_ref(a.user.id, display_name(a.user.first_name, a.user.last_name))
                    tag = ""
                    if a.status == "creator":
                        tag = " (owner)"
                    elif getattr(a, "custom_title", None):
                        tag = f" ({esc(a.custom_title)})"
                    if a.user.is_bot:
                        tag += " 🤖"
                    parts.append(who + tag)
                admin_line = "🛡 <b>Admins</b>: " + ", ".join(parts)
                if len(admins) > 12:
                    admin_line += f" +{len(admins) - 12} more"
                lines.append(admin_line)
        except UNREACHABLE:
            pass
    except UNREACHABLE:
        live_ok = False

    if not live_ok:
        lines.append("⚠️ Live data unavailable — I'm no longer in this chat (stored data only).")

    # --- stored data ---
    if row:
        lines.append(
            f"📅 tracked since {short_ts(row['first_seen'])} · last event {ago(row['last_seen'])}"
        )
    st = await db.chat_stats(chat_id)
    lines.append(
        f"💾 recorded: {st['msgs']:,} messages ({st['anon']} anonymous/channel) · "
        f"{st['seen']} members seen · {st['deleted']} deleted accounts"
    )

    hist = await db.member_count_history(chat_id, 8)
    if len(hist) >= 2:
        pairs = [f"{int(r['count']):,} ({short_ts(r['ts'])})" for r in reversed(hist)]
        lines.append("📈 <b>Member history</b>: " + " → ".join(pairs))

    top = await db.top_posters(chat_id, days=30, limit=10)
    if top:
        posts = [
            f"  • {user_ref(r['id'], display_name(r['first_name'], r['last_name']))} — {r['cnt']} msgs"
            for r in top
        ]
        lines.append("🥇 <b>Top posters (30d)</b>:\n" + "\n".join(posts))

    note = "ℹ️ “members seen” counts only people I've observed (posters, joiners, repliers) — the Bot API doesn't allow listing every member."
    lines.append("\n" + note)

    return clip("\n".join(lines))
