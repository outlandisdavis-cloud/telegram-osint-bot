"""User intelligence: /whois plus the forward-a-message lookup trick."""
from __future__ import annotations

import logging

from aiogram import Bot, F, Router
from aiogram.filters import Command, CommandObject
from aiogram.types import BufferedInputFile, Message

from db import Database
from services import guard
from services.lookup import live_lookup
from utils.fmt import ago, clip, display_name, esc, short_ts, user_ref
from utils.parse import explain_lookup_input, parse_lookup_arg
from utils.resolve import resolve_target

router = Router(name="whois")

LOG = logging.getLogger("whois")

WHOIS_USAGE = (
    "🔍 <b>Usage</b>: /whois &lt;@username | id&gt; — or reply to a message, "
    "or simply <b>forward me a message from that user</b>.\n\n"
    "Looks up a named Telegram user. For anyone not already stored from a "
    "previous lookup, /whois @anyone (or /lookup) resolves them live."
)


@router.message(Command("whois"))
async def cmd_whois(message: Message, command: CommandObject, db: Database, bot: Bot) -> None:
    target = await resolve_target(db, command.args, message.reply_to_message)
    if target is None:
        # Not in our database — try live resolution for @usernames.
        explanation = explain_lookup_input(command.args)
        if explanation:
            await message.answer(explanation)
            return
        parsed = parse_lookup_arg(command.args)
        if parsed is not None and parsed[0] == "username":
            refusal = await guard.check(message, db, "whois", parsed[1])
            if refusal:
                await message.answer(refusal)
                return
            result = await live_lookup(db, parsed[1])
            if result is not None:
                await message.answer(result.text, disable_web_page_preview=True)
                if result.photo:
                    try:
                        await message.answer_photo(
                            BufferedInputFile(data=result.photo, filename="profile.jpg")
                        )
                    except Exception as e:
                        LOG.debug("photo send failed: %s", e)
                return
            await message.answer(
                f"❓ No public Telegram profile found for <b>@{esc(parsed[1])}</b>.\n"
                "Check the spelling. If they have no public username, "
                "forward me a message from that person instead."
            )
            return
        await message.answer(WHOIS_USAGE)
        return
    if target.kind == "chat":
        await message.answer("That target is a chat — use /lookup for a named channel or group.")
        return
    report = await build_user_report(db, bot, target.id)
    await message.answer(report, disable_web_page_preview=True)


async def build_user_report(db: Database, bot: Bot, user_id: int) -> str:
    u = await db.get_user(user_id)
    if u is None:
        return (
            "❓ I don't have a stored lookup for this user yet. "
            "Run /whois @username or /lookup, or forward me one of their messages."
        )

    name = display_name(u["first_name"], u["last_name"])
    lines: list[str] = []

    badges = []
    if u["username"]:
        badges.append(f"@{esc(u['username'])}")
    if u["is_premium"]:
        badges.append("⭐ premium")
    if u["is_bot"]:
        badges.append("🤖 bot")
    header = f"👤 <b>{user_ref(user_id, name)}</b>"
    if badges:
        header += " · " + " · ".join(badges)
    lines.append(header)

    id_line = f"🆔 <code>{user_id}</code>"
    if u["phone"]:
        id_line += f" · 📱 <code>{esc(u['phone'])}</code>"
    lines.append(id_line)
    lines.append(
        f"📅 first stored {short_ts(u['first_seen'])} ({ago(u['first_seen'])}) · "
        f"last updated {ago(u['last_seen'])}"
    )

    names = await db.name_history(user_id, 6)
    if len(names) > 1:
        hist = []
        for r in names:
            label = display_name(r["first_name"], r["last_name"])
            if r["username"]:
                label += f" (@{esc(r['username'])})"
            hist.append(f"  • {short_ts(r['ts'])} — {esc(label)}")
        lines.append("\n🏷 <b>Profile history</b> (newest first):\n" + "\n".join(hist))

    return clip("\n".join(lines))


@router.message(F.chat.type == "private", F.forward_origin)
async def forwarded_lookup(message: Message, db: Database, bot: Bot) -> None:
    """Forwarded a message? Identify the original sender."""
    origin = message.forward_origin
    origin_type = getattr(origin, "type", None)

    if origin_type == "user" and origin.sender_user is not None:
        sender = origin.sender_user
        await db.upsert_user(
            sender.id,
            first_name=sender.first_name,
            last_name=sender.last_name,
            username=sender.username,
            is_bot=bool(sender.is_bot),
            is_premium=bool(getattr(sender, "is_premium", False)),
        )
        report = await build_user_report(db, bot, sender.id)
        await message.answer(
            "↪️ <b>Forwarded message — original sender</b>\n\n" + report,
            disable_web_page_preview=True,
        )
    elif origin_type == "hidden_user":
        await message.answer(
            "↪️ The sender's account is hidden by their privacy settings.\n"
            f"Visible name: <b>{esc(origin.sender_user_name)}</b> — no ID available."
        )
    elif origin_type == "channel" and origin.chat is not None:
        c = origin.chat
        handle = f" (@{esc(c.username)})" if c.username else ""
        lookup = f"/lookup @{esc(c.username)}" if c.username else f"ID <code>{c.id}</code>"
        await message.answer(
            f"↪️ Forwarded from the channel <b>{esc(c.title)}</b>{handle} · "
            f"{lookup}."
        )
    elif origin_type == "chat" and origin.sender_chat is not None:
        c = origin.sender_chat
        await message.answer(
            f"↪️ Sent anonymously by a member of <b>{esc(c.title)}</b> — "
            "individual user info is not available for anonymous senders."
        )
