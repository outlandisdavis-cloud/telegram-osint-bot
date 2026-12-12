"""Periodic snapshot loop.

Every SNAPSHOT_INTERVAL_MIN minutes it refreshes every chat the bot is still
in: live chat info (title/@username/description) and member counts. Member
count history enables growth reporting, and count changes fire watch alerts.

The first pass runs soon after startup (60s) to baseline fresh chats quickly.
"""
from __future__ import annotations

import asyncio
import logging

from aiogram import Bot
from aiogram.exceptions import (
    TelegramBadRequest,
    TelegramForbiddenError,
    TelegramNotFound,
)

import config
from db import Database
from services.alerts import AlertService
from utils.fmt import esc, utcnow

LOG = logging.getLogger("snapshot")

UNREACHABLE = (TelegramBadRequest, TelegramNotFound, TelegramForbiddenError)


async def run_snapshot_loop(bot: Bot, db: Database, alerts: AlertService) -> None:
    first = True
    while True:
        delay = 60 if first else config.SNAPSHOT_INTERVAL_MIN * 60
        first = False
        await asyncio.sleep(delay)
        try:
            rows = await db.chats_with_bot()
            LOG.info("snapshot pass: refreshing %d chat(s)", len(rows))
            for row in rows:
                await refresh_chat(bot, db, alerts, row["id"])
        except asyncio.CancelledError:
            raise
        except Exception:
            LOG.exception("snapshot pass failed")


async def refresh_chat(bot: Bot, db: Database, alerts: AlertService, chat_id: int) -> None:
    try:
        full = await bot.get_chat(chat_id)
    except UNREACHABLE:
        await db.set_bot_in_chat(chat_id, False)
        await alerts.chat_alert(
            chat_id,
            "❗ I can no longer access this chat (removed, deleted or restricted). "
            "Monitoring paused — re-add me as admin to resume.",
        )
        return

    now = utcnow()
    change = await db.upsert_chat(
        full.id,
        full.type,
        title=full.title,
        username=full.username,
        description=full.description,
        now=now,
    )
    if change is not None:
        await alerts.chat_alert(full.id, f"🏷 <b>Chat changed</b>: {esc(change.text())}")

    try:
        count = await bot.get_chat_member_count(full.id)
    except UNREACHABLE:
        return

    prev = await db.record_member_count(full.id, count, now)
    if prev is not None and prev != count:
        delta = count - prev
        arrow = "📈" if delta > 0 else "📉"
        await alerts.chat_alert(
            full.id, f"{arrow} <b>Members</b>: {prev:,} → {count:,} ({delta:+d})"
        )

    # Be gentle with the API on large fleets.
    await asyncio.sleep(0.2)
