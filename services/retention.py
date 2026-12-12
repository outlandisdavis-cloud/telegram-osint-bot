"""Scheduled data retention: purge old message text and old audit rows."""
from __future__ import annotations

import asyncio
import logging

import config
from db import Database

LOG = logging.getLogger("retention")

INTERVAL_SECONDS = 6 * 3600


async def run_once(db: Database) -> tuple[int, int]:
    messages = await db.purge_messages(config.RETENTION_DAYS) if config.RETENTION_DAYS else 0
    audit = await db.audit_purge(config.AUDIT_RETENTION_DAYS)
    if messages or audit:
        LOG.info("retention: purged %d message(s), %d audit row(s)", messages, audit)
    return messages, audit


async def run_retention_loop(db: Database) -> None:
    while True:
        try:
            await run_once(db)
        except asyncio.CancelledError:
            raise
        except Exception:
            LOG.exception("retention pass failed")
        await asyncio.sleep(INTERVAL_SECONDS)
