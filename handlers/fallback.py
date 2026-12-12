"""Last-resort handler: friendly replies for unrecognized PMs and
non-authorized users when the bot runs in private mode."""
from __future__ import annotations

from aiogram import F, Router
from aiogram.types import Message

import config

router = Router(name="fallback")


@router.message(F.chat.type == "private")
async def pm_fallback(message: Message) -> None:
    user = message.from_user
    if (
        config.ACCESS_MODE == "private"
        and config.ADMIN_IDS
        and user is not None
        and user.id not in config.ADMIN_IDS
    ):
        await message.answer("⛔ This bot is private — you're not on its access list.")
        return
    await message.answer(
        "🤖 Not a command I know — /help lists everything.\n"
        "Tip: forward me a message to look up its original sender."
    )
