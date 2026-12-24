"""OSINT anyone: /lookup (live resolution of arbitrary targets)."""
from __future__ import annotations

import logging

from aiogram import Router
from aiogram.filters import Command, CommandObject
from aiogram.types import BufferedInputFile, Message

from db import Database
from services import guard, mtproto
from services.lookup import db_footnote, live_lookup, user_card
from utils.fmt import esc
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
