"""Telegram OSINT bot — entry point.

Wiring:
  1. config, logging (console + rotating file), database
  2. audit middleware (every operator command is logged before it runs)
  3. command routers with admin-only access control
  4. background loops: audit retention, re-checks
  5. long polling for operator commands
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
from db import Database
from handlers import apply_access_control, routers
from handlers.registry import menu as command_menu
from services import httpc, mtproto
from services.audit import AuditMiddleware
from services.infra import run_infra_loop
from services.recheck import run_recheck_loop
from services.retention import run_retention_loop

LOG = logging.getLogger("main")

ALLOWED_UPDATES = [
    "message",
    "edited_message",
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

    # Handlers get the DB injected by parameter name (dp["db"]).
    dp["db"] = db

    # MTProto layer (optional): live lookups of named targets.
    await mtproto.start()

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
        asyncio.create_task(run_retention_loop(db)),
        asyncio.create_task(run_recheck_loop(bot, db)),
        asyncio.create_task(run_infra_loop(bot, db)),
    )

    LOG.info(
        "Bot up (access mode: %s). Name a target with /investigate, /lookup, or /whois.",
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
