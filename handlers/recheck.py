"""/recheck add|remove|list — scheduled re-sweeps with change alerts.

Two flavours of target are supported:
  • usernames   → Sherlock sweep diff (new/vanished profiles)
  • infrastructure (domain / ip / email / +phone) → RDAP, MX, Shodan, Wayback,
    mail-auth and Gravatar/GitHub snapshots, diffed on every pass.
"""
from __future__ import annotations

import re

from aiogram import Router
from aiogram.filters import Command, CommandObject
from aiogram.types import Message

import config
from db import Database
from services import guard, infra
from services.jobs import Job, manager
from services.recheck import run_one
from utils.fmt import esc
from utils.parse import parse_lookup_arg

router = Router(name="recheck")

USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,32}$")

RECHECK_USAGE = (
    "🔁 <b>Usage</b>:\n"
    "  /recheck add &lt;username | domain | ip | email | +phone&gt; — baseline now, "
    f"then re-check every {config.RECHECK_HOURS}h; changes are posted to this chat\n"
    "  /recheck remove &lt;target&gt;\n"
    "  /recheck list\n"
    f"At most {config.RECHECK_MAX_USERNAMES} targets per operator."
)


@router.message(Command("recheck"))
async def cmd_recheck(message: Message, command: CommandObject, db: Database) -> None:
    if message.from_user is None:
        return
    owner = message.from_user.id
    tokens = (command.args or "").split()
    if not tokens:
        await message.answer(RECHECK_USAGE)
        return
    action = tokens[0].lower()

    if action == "list":
        usernames = await db.recheck_list(owner)
        infra_rows = await db.infra_watch_list(owner)
        if not usernames and not infra_rows:
            await message.answer("🔁 No re-check watches. " + RECHECK_USAGE)
            return
        lines = ["🔁 <b>Your re-check watches</b>:"]
        for r in usernames:
            baseline = "baseline set" if r["last_run_ts"] else "waiting for first sweep"
            lines.append(f"  👤 @{esc(r['username'])} — {baseline}")
        if infra_rows:
            lines.append("\n🛰 <b>Infrastructure</b>:")
            for r in infra_rows:
                baseline = "baseline set" if r["last_run_ts"] else "waiting for first check"
                lines.append(
                    f"  • {esc(r['kind'])} <code>{esc(r['target'])}</code> — {baseline}"
                )
        await message.answer("\n".join(lines), disable_web_page_preview=True)
        return

    if action not in ("add", "remove") or len(tokens) < 2:
        await message.answer(RECHECK_USAGE)
        return

    target_raw = tokens[1]
    infra_target = infra.classify(target_raw)

    if infra_target is not None:
        kind, value = infra_target
        if action == "remove":
            removed = await db.infra_watch_remove(owner, kind, value)
            text = (
                f"✅ Stopped re-checking {esc(kind)} <code>{esc(value)}</code>."
                if removed
                else f"{esc(kind)} <code>{esc(value)}</code> is not on your list."
            )
            await message.answer(text)
            return

        refusal = await guard.check(message, db, "recheck", value)
        if refusal:
            await message.answer(refusal)
            return
        total = len(await db.recheck_list(owner)) + len(await db.infra_watch_list(owner))
        if total >= config.RECHECK_MAX_USERNAMES:
            await message.answer(
                f"⏱ You already watch {config.RECHECK_MAX_USERNAMES} targets. "
                "Remove one with /recheck remove first."
            )
            return
        if not await db.infra_watch_add(owner, message.chat.id, kind, value):
            await message.answer(f"{esc(kind)} <code>{esc(value)}</code> is already tracked.")
            return

        row = next(
            r
            for r in await db.infra_watch_list(owner)
            if r["target"] == value.lower() and r["kind"] == kind
        )

        async def infra_factory(job: Job):
            job.progress = "baseline snapshot"
            _first, _changes = await infra.run_one(db, row)
            return (
                f"🛰 Baseline recorded for {esc(kind)} <code>{esc(value)}</code>. "
                f"Changes will be posted here every {config.RECHECK_HOURS}h.",
                None,
            )

        job = manager.submit(
            message.bot, message.chat.id, owner, "recheck",
            f"baseline {kind} {value}", infra_factory,
        )
        await message.answer(
            f"🛰 Watching {esc(kind)} <code>{esc(value)}</code> for changes. "
            f"Job #{job.id} is taking the baseline snapshot now."
        )
        return

    parsed = parse_lookup_arg(target_raw)
    username = parsed[1] if parsed is not None and parsed[0] == "username" else target_raw.lstrip("@")
    if not USERNAME_RE.match(username):
        await message.answer(RECHECK_USAGE)
        return

    if action == "remove":
        removed = await db.recheck_remove(owner, username)
        text = (
            f"✅ Stopped re-checking @{esc(username)}."
            if removed else f"@{esc(username)} is not on your list."
        )
        await message.answer(text)
        return

    refusal = await guard.check(message, db, "recheck", username)
    if refusal:
        await message.answer(refusal)
        return
    total = len(await db.recheck_list(owner)) + len(await db.infra_watch_list(owner))
    if total >= config.RECHECK_MAX_USERNAMES:
        await message.answer(
            f"⏱ You already watch {config.RECHECK_MAX_USERNAMES} targets. "
            "Remove one with /recheck remove first."
        )
        return
    if not await db.recheck_add(owner, message.chat.id, username):
        await message.answer(f"@{esc(username)} is already on your re-check list.")
        return

    row = next(
        r for r in await db.recheck_list(owner) if r["username"] == username.lower()
    )

    async def factory(job: Job):
        job.progress = "baseline sweep"
        _first, count, _change = await run_one(db, row)
        return (
            f"🔁 Baseline recorded for <b>@{esc(username)}</b>: {count} profile(s). "
            f"Changes will be posted here every {config.RECHECK_HOURS}h.",
            None,
        )

    job = manager.submit(
        message.bot, message.chat.id, owner, "recheck", f"baseline @{username}", factory
    )
    await message.answer(
        f"🔁 Watching <b>@{esc(username)}</b>. Job #{job.id} is taking the baseline sweep now."
    )
