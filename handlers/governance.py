"""Operator governance: /purpose, /audit, /dnt (do-not-target list)."""
from __future__ import annotations

from aiogram import Router
from aiogram.filters import Command, CommandObject
from aiogram.types import Message

import config
from db import Database
from services import contact_intel
from services.guard import valid_purpose
from utils.fmt import ago, esc, short_ts
from utils.parse import normalize_identifier, parse_lookup_arg

router = Router(name="governance")

PURPOSE_USAGE = (
    "🧾 <b>Usage</b>: /purpose &lt;reason&gt; — required before sensitive lookups "
    "(lookup, scan, phone, email, whois, sherlock, harvest, investigate).\n"
    "Example: /purpose verifying a seller before a payment\n"
    f"Valid for {config.PURPOSE_TTL_HOURS}h. Use /purpose alone to see the current one."
)

DNT_USAGE = (
    "🚫 <b>Usage</b>:\n"
    "  /dnt add &lt;target&gt; [note] — block sensitive lookups on this identifier\n"
    "  /dnt remove &lt;target&gt;\n"
    "  /dnt list"
)

FORGET_USAGE = (
    "🧽 <b>Usage</b>: /forget &lt;@user | id | +phone | email | domain&gt;\n"
    "Erases everything this bot stored for that identifier: profile, name history, "
    "sightings, messages, photo fingerprint, watches, re-checks, cases and graph "
    "links. Irreversible — and it cannot reach copies you exported: delete those too."
)


@router.message(Command("forget"))
async def cmd_forget(message: Message, command: CommandObject, db: Database) -> None:
    raw = (command.args or "").strip()
    if not raw:
        await message.answer(FORGET_USAGE)
        return

    ident = normalize_identifier(raw)
    parsed = parse_lookup_arg(raw)
    subject = ident
    counts: dict[str, int] = {}

    if parsed is not None and parsed[0] == "username":
        row = await db.get_user_by_username(parsed[1])
        if row is not None:
            counts = await db.forget_user(row["id"])
            subject = f"@{parsed[1]} (id {row['id']})"
        else:
            counts = await db.forget_identifier(ident)
    elif parsed is not None and parsed[0] == "phone":
        row = await db.get_user_by_phone(parsed[1])
        if row is not None:
            counts = await db.forget_user(row["id"])
        counts.update(await db.forget_identifier(ident))
    elif contact_intel.valid_email(raw):
        counts = await db.forget_identifier(raw.lower())
        subject = raw.lower()
    else:
        counts = await db.forget_identifier(ident)

    total = sum(counts.values())
    deleted = [f"{name}: {count}" for name, count in sorted(counts.items()) if count]
    lines = [f"🧽 <b>Erased</b> <code>{esc(subject)}</code> — {total} row(s) deleted."]
    if deleted:
        lines.append("  " + " · ".join(esc(item) for item in deleted))
    else:
        lines.append("  Nothing was stored for that identifier.")
    lines.append(
        "\n<i>Message text inside exports or backups is outside this bot — delete "
        "those copies yourself.</i>"
    )
    await message.answer("\n".join(lines))


@router.message(Command("purpose"))
async def cmd_purpose(message: Message, command: CommandObject, db: Database) -> None:
    if message.from_user is None:
        return
    text = (command.args or "").strip()
    if not text:
        current = await db.get_purpose(message.from_user.id, config.PURPOSE_TTL_HOURS)
        if current:
            await message.answer(f"🧾 Current purpose: <i>{esc(current)}</i>")
        else:
            await message.answer("🧾 No active purpose. " + PURPOSE_USAGE)
        return
    if not valid_purpose(text):
        await message.answer(
            "❗ Give a real reason of 8–200 characters. "
            "A pasted list of slash commands is not a purpose.\n\n" + PURPOSE_USAGE
        )
        return
    await db.set_purpose(message.from_user.id, text)
    await message.answer(
        f"✅ Purpose recorded for the next {config.PURPOSE_TTL_HOURS}h and attached to "
        "every sensitive lookup in the audit log."
    )


@router.message(Command("audit"))
async def cmd_audit(message: Message, command: CommandObject, db: Database) -> None:
    if message.from_user is None:
        return
    limit = 15
    if command.args and command.args.strip().isdigit():
        limit = max(1, min(100, int(command.args.strip())))
    rows = await db.audit_recent(message.from_user.id, limit)
    if not rows:
        await message.answer("📜 No audit entries yet.")
        return
    lines = [f"📜 <b>Your last {len(rows)} command(s)</b>:"]
    for r in rows:
        args = f" {esc(r['args'][:60])}" if r["args"] else ""
        purpose = f" · <i>{esc(r['purpose'][:40])}</i>" if r["purpose"] else ""
        lines.append(f"  • {short_ts(r['ts'])} /{esc(r['command'])}{args}{purpose}")
    await message.answer("\n".join(lines))


@router.message(Command("dnt"))
async def cmd_dnt(message: Message, command: CommandObject, db: Database) -> None:
    tokens = (command.args or "").split()
    if not tokens:
        await message.answer(DNT_USAGE)
        return
    action = tokens[0].lower()

    if action == "list":
        rows = await db.dnt_list()
        if not rows:
            await message.answer("🚫 The do-not-target list is empty.")
            return
        lines = [f"🚫 <b>Do-not-target list</b> ({len(rows)}):"]
        for r in rows:
            note = f" — {esc(r['note'])}" if r["note"] else ""
            lines.append(f"  • <code>{esc(r['identifier'])}</code>{note} · {ago(r['added_ts'])}")
        await message.answer("\n".join(lines))
        return

    if action not in ("add", "remove") or len(tokens) < 2:
        await message.answer(DNT_USAGE)
        return
    ident = normalize_identifier(tokens[1])
    if not ident:
        await message.answer(DNT_USAGE)
        return

    if action == "add":
        note = " ".join(tokens[2:])
        added = await db.dnt_add(ident, note)
        text = (
            f"🚫 <code>{esc(ident)}</code> added. Sensitive lookups on it are now refused."
            if added else f"<code>{esc(ident)}</code> was already on the list."
        )
        await message.answer(text)
        return

    removed = await db.dnt_remove(ident)
    text = (
        f"✅ <code>{esc(ident)}</code> removed from the list."
        if removed else f"<code>{esc(ident)}</code> is not on the list."
    )
    await message.answer(text)
