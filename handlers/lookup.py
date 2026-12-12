"""OSINT anyone: /lookup (live resolution of arbitrary targets) and /scan
(import external communities into the cross-reference graph)."""
from __future__ import annotations

import logging

from aiogram import Router
from aiogram.filters import Command, CommandObject
from aiogram.types import BufferedInputFile, Message

from db import Database
from services import guard, mtproto
from services.jobs import manager
from services.lookup import db_footnote, live_lookup, user_card
from utils.fmt import chat_ref, esc
from utils.parse import explain_lookup_input, parse_lookup_arg

LOG = logging.getLogger("lookup")

router = Router(name="lookup")

LOOKUP_USAGE = (
    "🎯 <b>Usage</b>: /lookup &lt;@username | t.me link | phone&gt;\n"
    "Resolves ANY Telegram target live and stores what it finds:\n"
    "  • user → real ID, names, bio, premium, last-seen hint, photo\n"
    "  • phone → is it registered? + the linked account (needs MTProto)\n"
    "  • channel/group → title, description, participant count\n\n"
    "Without an MTProto account connected, public web previews are used "
    "(shallow — no IDs on users, no phone checks)."
)

SCAN_USAGE = (
    "📡 <b>Usage</b>: /scan &lt;@channel | t.me link&gt; [limit]\n"
    "Imports the participant list of a public channel/supergroup into the "
    "database without anyone joining it — afterwards /common, /overlap, "
    "/similar and /watch cover that community too.\n"
    "Default limit 500, max 10000; big scans take a while."
)

NEED_MTPROTO = (
    "🔌 This capability needs the MTProto layer (a logged-in user account):\n"
    "  1. https://my.telegram.org → API development tools → create an app\n"
    "  2. Put TG_API_ID and TG_API_HASH into .env\n"
    "  3. Run <code>python scripts/mtproto_login.py</code> once\n"
    "  4. Restart the bot\n\n"
    "Until then /lookup still works in shallow mode via public previews.\n"
    "⚠️ Note: automating a personal account is against Telegram's ToS — "
    "standard practice in the OSINT world, but the (small) risk is yours."
)


async def _send_card(message: Message, text: str, photo: bytes | None) -> None:
    await message.answer(text, disable_web_page_preview=True)
    if photo:
        try:
            await message.answer_photo(
                BufferedInputFile(data=photo, filename="profile.jpg")
            )
        except Exception as e:  # photo delivery is best-effort
            LOG.debug("photo send failed: %s", e)


@router.message(Command("lookup"))
async def cmd_lookup(message: Message, command: CommandObject, db: Database) -> None:
    explanation = explain_lookup_input(command.args)
    if explanation:
        await message.answer(explanation)
        return
    parsed = parse_lookup_arg(command.args)
    if parsed is None:
        await message.answer(LOOKUP_USAGE)
        return
    kind, value = parsed

    refusal = await guard.check(message, db, "lookup", value)
    if refusal:
        await message.answer(refusal)
        return

    if kind == "phone":
        if mtproto.client() is None:
            await message.answer("📞 Phone lookups need the MTProto layer.\n\n" + NEED_MTPROTO)
            return
        try:
            d = await mtproto.lookup_phone(db, value)
        except Exception as e:
            LOG.warning("phone lookup failed: %s", e)
            await message.answer("❗ Phone lookup failed (rate limit or network) — try again shortly.")
            return
        if d is None:
            await message.answer(
                f"📞 <code>{esc(value)}</code> is <b>not registered</b> on Telegram "
                "(or hidden from this account's contact imports)."
            )
            return
        await _send_card(
            message,
            user_card(d) + "\n\n" + await db_footnote(db, d["id"]),
            d.get("photo"),
        )
        return

    result = await live_lookup(db, value)
    if result is None:
        await message.answer(
            f"❓ No public Telegram profile found for <b>@{esc(value)}</b>.\n"
            "Check the spelling. If they have no public username, "
            "forward me a message from that person instead."
        )
        return
    await _send_card(message, result.text, result.photo)


@router.message(Command("scan"))
async def cmd_scan(message: Message, command: CommandObject, db: Database) -> None:
    from telethon import errors as tg_errors

    tokens = (command.args or "").split()
    parsed = parse_lookup_arg(tokens[0] if tokens else None)
    if parsed is None or parsed[0] != "username":
        await message.answer(SCAN_USAGE)
        return
    if mtproto.client() is None:
        await message.answer(SCAN_USAGE.split("\n", 1)[0] + "\n\n" + NEED_MTPROTO)
        return

    username = parsed[1]
    refusal = await guard.check(message, db, "scan", username)
    if refusal:
        await message.answer(refusal)
        return
    limit = 500
    if len(tokens) > 1 and tokens[1].isdigit():
        limit = min(10_000, max(10, int(tokens[1])))

    try:
        entity = await mtproto.resolve_for_scan(username)
    except ValueError:
        await message.answer(f"❓ @{esc(username)} doesn't exist or isn't public.")
        return
    except Exception as e:
        LOG.warning("resolve for scan failed: %s", e)
        await message.answer("❗ Could not resolve that chat (network or rate limit).")
        return

    if hasattr(entity, "first_name"):
        await message.answer(
            f"@{esc(username)} is a user — /scan imports channels/groups. Use /lookup instead."
        )
        return

    ch_id = mtproto.bot_api_id(entity)
    kind = "supergroup" if getattr(entity, "megagroup", False) else "channel"
    title = getattr(entity, "title", None)
    handle = getattr(entity, "username", None)

    async def factory(job):
        def progress(n: int) -> None:
            job.progress = f"{n:,} of up to {limit:,} scanned"

        try:
            scanned, new_seen, gone = await mtproto.scan_participants(db, entity, limit, progress)
        except tg_errors.ChannelPrivateError:
            return ("🔒 That chat is private — the connected account must be a member to scan it.", None)
        except tg_errors.FloodWaitError as e:
            return (f"⏳ Telegram rate limit — please retry in {e.seconds}s.", None)
        text = (
            f"✅ Imported <b>{scanned:,}</b> participants from "
            f"{chat_ref(title, handle, ch_id)} ({kind}).\n"
            f"🆕 <b>{new_seen:,}</b> were new to the database.\n"
            + (
                f"👋 <b>{len(gone):,}</b> earlier member(s) were not in this scan "
                "(left, banned or hidden).\n"
                if gone
                else ""
            )
            + f"\nNow cross-referenceable: /chatinfo {ch_id}, /overlap, /common, /similar — "
            f"and watchable: /watch {ch_id}."
        )
        return text, None

    job = manager.submit(
        message.bot, message.chat.id, message.from_user.id,
        "scan", f"scan @{username} (up to {limit:,})", factory,
    )
    await message.answer(
        f"📡 Job #{job.id} queued: importing up to {limit:,} participants of "
        f"<b>@{esc(username)}</b>. /jobs shows progress; /cancel {job.id} stops it."
    )
