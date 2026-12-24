"""Scheduled data retention: purge old audit rows."""
from __future__ import annotations

import asyncio
import logging

import config
from db import Database

LOG = logging.getLogger("retention")

INTERVAL_SECONDS = 6 * 3600


async def run_once(db: Database) -> tuple[int, int]:
    audit = await db.audit_purge(config.AUDIT_RETENTION_DAYS)
    if audit:
        LOG.info("retention: purged %d audit row(s)", audit)
    return 0, audit


async def run_retention_loop(db: Database) -> None:
    while True:
        try:
            await run_once(db)
        except asyncio.CancelledError:
            raise
        except Exception:
            LOG.exception("retention pass failed")
        await asyncio.sleep(INTERVAL_SECONDS)
