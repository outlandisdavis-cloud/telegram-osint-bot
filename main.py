"""Telegram OSINT bot — entry point.

Wiring:
  1. config, logging (console + rotating file), database
  2. update-level collector middleware (passive ingest of everything observed)
  3. audit middleware (every operator command is logged before it runs)
  4. command routers with admin-only access control
  5. background loops: snapshots, digests, retention, re-checks
  6. long polling with the update types the collector needs
"""
from __future__ import annotations

import asyncio
import logging
import logging.handlers
import os
import sys

from aiogram import Bot, Dispatcher
from aiogram.client.default import DefaultBotProperties
from aiogram.enums import ParseMode

import config
from collectors.middleware import CollectorMiddleware
from collectors.snapshot import run_snapshot_loop
from db import Database
from handlers import apply_access_control, routers
from handlers.registry import menu as command_menu
from services import httpc, mtproto
from services.alerts import AlertService
from services.audit import AuditMiddleware
from services.digest import run_digest_loop
from services.infra import run_infra_loop
from services.recheck import run_recheck_loop
from services.retention import run_retention_loop

LOG = logging.getLogger("main")

# Without this explicit list Telegram would not deliver chat_member
# (join/leave/ban/admin) updates, which the collector depends on.
ALLOWED_UPDATES = [
    "message",
    "edited_message",
    "channel_post",
    "edited_channel_post",
    "chat_member",
    "my_chat_member",
]

COMMANDS = command_menu()


async def main() -> None:
    os.makedirs(config.LOG_DIR, exist_ok=True)
    log_format = "%(asctime)s %(levelname)-7s %(name)s: %(message)s"
    file_handler = logging.handlers.RotatingFileHandler(
        os.path.join(config.LOG_DIR, "bot.log"),
        maxBytes=5 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8",
    )
    file_handler.setFormatter(logging.Formatter(log_format))
    logging.basicConfig(
        level=config.LOG_LEVEL,
        format=log_format,
        handlers=[logging.StreamHandler(), file_handler],
    )

    for problem in config.validate():
        LOG.warning("CONFIG: %s", problem)
    if not config.BOT_TOKEN:
        LOG.error(
            "BOT_TOKEN missing — create a bot via @BotFather, copy .env.example "
            "to .env and fill it in. See README.md."
        )
        sys.exit(1)

    bot = Bot(token=config.BOT_TOKEN, default=DefaultBotProperties(parse_mode=ParseMode.HTML))
    dp = Dispatcher()

    db = Database(config.DB_PATH)
    await db.init()
    alerts = AlertService(bot, db)

    # Handlers get the DB injected by parameter name (dp["db"]).
    dp["db"] = db

    # MTProto layer (optional): live lookups of arbitrary targets.
    await mtproto.start()

    # Passive collection runs for EVERY update, before any handler.
    dp.update.outer_middleware(CollectorMiddleware(db, alerts))
    # Every operator command is written to the audit log before it runs.
    dp.message.outer_middleware(AuditMiddleware(db))

    apply_access_control()
    for router in routers:
        dp.include_router(router)

    try:
        await bot.set_my_commands(COMMANDS)
    except Exception as e:  # non-fatal: commands just won't show in the menu
        LOG.warning("could not set bot command menu: %s", e)

    background = (
        asyncio.create_task(run_snapshot_loop(bot, db, alerts)),
        asyncio.create_task(run_digest_loop(bot, db)),
        asyncio.create_task(run_retention_loop(db)),
        asyncio.create_task(run_recheck_loop(bot, db)),
        asyncio.create_task(run_infra_loop(bot, db)),
    )

    LOG.info(
        "Bot up (access mode: %s). Add it to the chats you monitor — as ADMIN, "
        "with privacy mode disabled — to start collecting.",
        config.ACCESS_MODE,
    )
    try:
        await dp.start_polling(bot, allowed_updates=ALLOWED_UPDATES)
    finally:
        for task in background:
            task.cancel()
        for task in background:
            try:
                await task
            except asyncio.CancelledError:
                pass
        await mtproto.stop()
        await httpc.close()
        await db.close()
        LOG.info("shutdown complete")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except (KeyboardInterrupt, SystemExit):
        pass
