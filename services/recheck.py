"""Scheduled username re-checks: sweep each watched username on a schedule and
report profiles that appeared or disappeared since the previous sweep."""
from __future__ import annotations

import asyncio
import json
import logging

from aiogram import Bot

import config
from db import Database
from services import tooling
from utils.fmt import esc

LOG = logging.getLogger("recheck")

INITIAL_DELAY_SECONDS = 600


def diff_sites(old: list[str], new: list[str]) -> tuple[list[str], list[str]]:
    before, after = set(old), set(new)
    return sorted(after - before), sorted(before - after)


async def run_one(db: Database, row) -> tuple[bool, int, str | None]:
    """Sweep one watch. Returns (was_baseline, profile_count, change_text_or_None).
    Does not send anything; callers decide where the change text goes."""
    first_run = row["last_run_ts"] is None
    result = await tooling.run_sherlock(row["username"])
    sites = sorted({site for site, _ in result["found"]})
    previous = json.loads(row["sites"] or "[]")
    await db.recheck_update(row["id"], sites)

    if first_run:
        return True, len(sites), None
    added, removed = diff_sites(previous, sites)
    if not added and not removed:
        return False, len(sites), None

    lines = [f"🔁 <b>Re-check</b> · @{esc(row['username'])}"]
    if added:
        lines.append("🆕 new profiles: " + ", ".join(esc(s) for s in added[:20]))
    if removed:
        lines.append("🗑 gone: " + ", ".join(esc(s) for s in removed[:20]))
    return False, len(sites), "\n".join(lines)


async def run_all(bot: Bot, db: Database) -> None:
    for row in await db.recheck_all():
        try:
            _first, _count, change = await run_one(db, row)
        except tooling.ToolError as e:
            LOG.warning("recheck of %s skipped: %s", row["username"], e)
            continue
        if change:
            await bot.send_message(row["chat_id"], change)
        await asyncio.sleep(5)


async def run_recheck_loop(bot: Bot, db: Database) -> None:
    await asyncio.sleep(INITIAL_DELAY_SECONDS)
    while True:
        try:
            await run_all(bot, db)
        except asyncio.CancelledError:
            raise
        except Exception:
            LOG.exception("recheck pass failed")
        await asyncio.sleep(config.RECHECK_HOURS * 3600)
