"""Delivers watch alerts to the chat where each /watch command was issued."""
from __future__ import annotations

import logging
import time

from aiogram import Bot
from aiogram.exceptions import TelegramBadRequest, TelegramForbiddenError

from db import Database
from utils.fmt import display_name, user_ref

LOG = logging.getLogger("alerts")

# Per destination chat: at most this many alerts per rolling 60s window.
MAX_PER_MINUTE = 10


class AlertService:
    def __init__(self, bot: Bot, db: Database):
        self._bot = bot
        self._db = db
        self._recent: dict[int, list[float]] = {}

    async def _deliver(self, dest_chat_id: int, text: str) -> None:
        now = time.monotonic()
        bucket = [t for t in self._recent.get(dest_chat_id, []) if now - t < 60.0]
        if len(bucket) >= MAX_PER_MINUTE:
            LOG.warning("flood guard: dropping alert to chat %s", dest_chat_id)
            return
        bucket.append(now)
        self._recent[dest_chat_id] = bucket

        try:
            await self._bot.send_message(dest_chat_id, text)
        except TelegramForbiddenError:
            # Owner blocked the bot — their watches are undeliverable now.
            await self._db.drop_watches_for_destination(dest_chat_id)
        except TelegramBadRequest as e:
            LOG.debug("alert to %s failed: %s", dest_chat_id, e)

    async def user_alert(self, user_id: int, text: str) -> None:
        """Send an alert about a watched user to everyone watching them."""
        rows = await self._db.watches_for_user(user_id)
        if not rows:
            return
        urow = await self._db.get_user(user_id)
        name = display_name(urow["first_name"], urow["last_name"]) if urow else f"user {user_id}"
        head = f"👁 <b>Watch</b> · {user_ref(user_id, name)}\n"
        for row in rows:
            await self._deliver(row["chat_id"], head + text)

    async def chat_alert(self, chat_id: int, text: str) -> None:
        """Send an alert about a watched chat to everyone watching it."""
        rows = await self._db.watches_for_chat(chat_id)
        if not rows:
            return
        head = f"📢 <b>Watch</b> · chat <code>{chat_id}</code>\n"
        for row in rows:
            await self._deliver(row["chat_id"], head + text)
