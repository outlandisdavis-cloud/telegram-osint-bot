"""Digest reports: roll up recent collector activity into one message.

Two modes:
- On demand via /digest <hours> (handled in handlers/intel.py).
- Scheduled daily at DIGEST_DAILY_HOUR (UTC), delivered to each ADMIN_IDS
  user in PM by the loop started from main.py.
"""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone

from aiogram import Bot
from aiogram.exceptions import TelegramBadRequest, TelegramForbiddenError

import config
from db import Database
from utils.fmt import (
    chat_ref,
    clip,
    display_name,
    esc,
    row_chat_ref,
    row_user_ref,
    short_ts,
    user_ref,
)

LOG = logging.getLogger("digest")


def _since_iso(hours: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat(timespec="seconds")


async def build_digest(db: Database, hours: int = 24) -> str:
    """Collect a digest of everything that happened in the last N hours."""
    since = _since_iso(hours)
    sections: list[str] = []

    users = await db.new_users_since(since, limit=10)
    if users:
        more = "+" if len(users) == 10 else ""
        lines = [f"👥 <b>New users seen</b> ({len(users)}{more}):"]
        for u in users:
            lines.append(
                f"  • {row_user_ref(u)}"
                + (f" · @{esc(u['username'])}" if u["username"] else "")
                + f" — {short_ts(u['first_seen'])}"
            )
        sections.append("\n".join(lines))

    renames = await db.renames_since(since, limit=10)
    if renames:
        lines = ["🏷 <b>Profile changes</b>:"]
        for r in renames:
            old = display_name(r["first_name"], r["last_name"])
            prev = (r["old_name"] or "").strip()
            line = f"  • {esc(prev or '—')} → <b>{esc(old)}</b>"
            if r["old_username"] != r["username"]:
                line += f" · @{esc(r['old_username'] or '—')} → @{esc(r['username'] or '—')}"
            lines.append(line)
        sections.append("\n".join(lines))

    sightings = await db.new_sightings_since(since, limit=10)
    if sightings:
        more = "+" if len(sightings) == 10 else ""
        lines = [f"👀 <b>Users newly seen in chats</b> ({len(sightings)}{more}):"]
        for s in sightings:
            who = user_ref(s["user_id"], display_name(s["first_name"], s["last_name"]))
            where = chat_ref(s["chat_title"], s["chat_username"])
            lines.append(f"  • {who} → {where} · {short_ts(s['first_seen'])}")
        sections.append("\n".join(lines))

    chats = await db.new_chats_since(since, limit=10)
    if chats:
        lines = ["💬 <b>New chats tracked</b>:"]
        for c in chats:
            lines.append(f"  • {row_chat_ref(c)} · {esc(c['type'])}")
        sections.append("\n".join(lines))

    deltas = []
    for row in await db.member_count_changes(since):
        oldest, newest = int(row["oldest"]), int(row["newest"])
        if newest != oldest:
            deltas.append((row, oldest, newest))
    if deltas:
        deltas.sort(key=lambda d: abs(d[2] - d[1]), reverse=True)
        lines = ["📈 <b>Member-count changes</b>:"]
        for chat, old, new in deltas[:5]:
            arrow = "📈" if new > old else "📉"
            ref = chat_ref(chat["title"], chat["username"], chat["chat_id"])
            lines.append(f"  {arrow} {ref}: {old:,} → {new:,} ({new - old:+d})")
        if len(deltas) > 5:
            lines.append(f"  … and {len(deltas) - 5} more chats changed")
        sections.append("\n".join(lines))

    posters = await db.active_posters(since, limit=5)
    if posters:
        lines = ["🔥 <b>Most active posters</b>:"]
        for i, p in enumerate(posters, 1):
            lines.append(
                f"  {i}. {row_user_ref(p)} — {p['cnt']} msgs in {p['chats']} chat(s)"
            )
        sections.append("\n".join(lines))

    if not sections:
        return (
            f"📋 <b>Digest</b> — last {hours}h (since {short_ts(since)} UTC)\n\n"
            "A quiet period — nothing new observed in monitored chats."
        )

    header = f"📋 <b>Digest</b> — last {hours}h (since {short_ts(since)} UTC)"
    return clip(header + "\n\n" + "\n\n".join(sections))


async def run_digest_loop(bot: Bot, db: Database) -> None:
    """Deliver a daily digest to every admin at DIGEST_DAILY_HOUR (UTC)."""
    hour = config.DIGEST_DAILY_HOUR
    if hour is None:
        return  # scheduling disabled
    if not config.ADMIN_IDS:
        LOG.warning(
            "DIGEST_DAILY_HOUR is set but ADMIN_IDS is empty — "
            "nowhere to deliver the digest; scheduling disabled."
        )
        return

    LOG.info("daily digest scheduled for %02d:00 UTC", hour)
    while True:
        now = datetime.now(timezone.utc)
        target = now.replace(hour=hour, minute=0, second=0, microsecond=0)
        if target <= now:
            target += timedelta(days=1)
        await asyncio.sleep((target - now).total_seconds())
        try:
            text = await build_digest(db, hours=24)
            for admin_id in sorted(config.ADMIN_IDS):
                try:
                    await bot.send_message(admin_id, "📬 <b>Daily digest</b>\n\n" + text)
                except (TelegramForbiddenError, TelegramBadRequest) as e:
                    LOG.warning("daily digest to admin %s failed: %s", admin_id, e)
        except asyncio.CancelledError:
            raise
        except Exception:
            LOG.exception("daily digest failed")
