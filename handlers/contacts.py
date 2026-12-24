"""Contact OSINT: /phone (offline metadata + optional Numverify cross-check
+ Telegram check) and /email (Gravatar, GitHub, optional HIBP breach check
and Hunter.io deliverability verification)."""
from __future__ import annotations

import logging

import phonenumbers
from aiogram import Router
from aiogram.filters import Command, CommandObject
from aiogram.types import Message

import config
from db import Database
from services import guard, mtproto
from services.contact_intel import (
    fetch_numverify,
    phone_intel,
    valid_email,
)
from services.investigate import collect_email
from services.lookup import db_footnote, user_card
from services.report import assemble, case_footer, save_case
from utils.fmt import clip, esc
from utils.parse import parse_lookup_arg

router = Router(name="contacts")

LOG = logging.getLogger("contacts")

PHONE_USAGE = (
    "📞 <b>Usage</b>: /phone &lt;number&gt;\n"
    "Offline intel (validity, country, region, carrier, line type, timezones)\n"
    "+ optional Numverify cross-check (NUMVERIFY_API_KEY)\n"
    "+ a Telegram registration check via the connected account.\n"
    "Example: /phone +1 555 123 4567"
)

EMAIL_USAGE = (
    "📧 <b>Usage</b>: /email &lt;address&gt;\n"
    "Checks public sources: Gravatar profile, GitHub accounts, breach\n"
    "history via Have I Been Pwned (HIBP_API_KEY) and deliverability\n"
    "via Hunter.io (HUNTER_IO_KEY) when those keys are configured.\n"
    "Example: /email someone@example.com"
)


@router.message(Command("phone"))
async def cmd_phone(message: Message, command: CommandObject, db: Database) -> None:
    if not (command.args or "").strip():
        await message.answer(
            "📞 Add a phone number in international format, e.g. "
            "<code>/phone +1 555 123 4567</code>."
        )
        return
    parsed = parse_lookup_arg(command.args)
    if parsed is None or parsed[0] != "phone":
        await message.answer(
            "📞 That doesn't look like a phone number. Use digits with a country "
            "code, e.g. <code>+1 555 123 4567</code>.\n"
            "For an email use <code>/email</code>; for a handle use <code>/whois</code>."
        )
        return
    number = parsed[1]
    refusal = await guard.check(message, db, "phone", number)
    if refusal:
        await message.answer(refusal)
        return

    try:
        info = phone_intel(number)
    except phonenumbers.NumberParseException:
        await message.answer("❗ That doesn't parse as a phone number. Use international format: +1 555 123 4567")
        return

    lines = [f"📞 <b>Phone intelligence</b> — <code>{esc(info['international'])}</code>"]
    if not info["valid"]:
        lines.append("⚠️ Number appears <b>invalid</b> for its range (results below may be off)")
    geo = info["geolocation"]
    place = " · ".join(p for p in (info["country"], geo) if p) or "unknown region"
    lines.append(f"🌍 {esc(place)}")
    detail = []
    if info["carrier"]:
        detail.append(f"carrier: {esc(info['carrier'])}")
    detail.append(f"type: {esc(info['line_type'])}")
    lines.append("📡 " + " · ".join(detail))
    if info["timezones"]:
        lines.append(f"🕒 {esc(', '.join(info['timezones']))}")

    # Live carrier/line-type cross-check (only when a Numverify key is set)
    if config.NUMVERIFY_API_KEY:
        nv = await fetch_numverify(info["e164"], config.NUMVERIFY_API_KEY)
        if nv is not None:
            verdict = "valid" if nv["valid"] else "INVALID"
            detail = " · ".join(
                p for p in (nv["carrier"], nv["line_type"], nv["location"] or nv["country_name"]) if p
            )
            lines.append(f"📡 Numverify: <b>{verdict}</b>" + (f" · {esc(detail)}" if detail else ""))
        else:
            lines.append("📡 Numverify: check unavailable right now (rate limit or bad key)")

    # Telegram registration check through the MTProto layer
    if mtproto.client() is not None:
        try:
            tg = await mtproto.lookup_phone(db, number)
        except Exception as e:
            LOG.warning("telegram phone check failed: %s", e)
            tg = None
            lines.append("📲 Telegram: check failed (rate limit) — retry in a minute")
        else:
            if tg is not None:
                lines.append("📲 <b>Telegram: REGISTERED</b>")
                lines.append("")
                lines.append(user_card(tg))
                lines.append("")
                lines.append(await db_footnote(db, tg["id"]))
            else:
                lines.append("📲 Telegram: <b>not registered</b> (or hidden from contact imports)")
    else:
        lines.append("📲 Telegram: check unavailable — MTProto layer not connected")

    await message.answer(clip("\n".join(lines)), disable_web_page_preview=True)


@router.message(Command("email"))
async def cmd_email(message: Message, command: CommandObject, db: Database) -> None:
    parts = (command.args or "").split()
    token = parts[0] if parts else ""
    if not valid_email(token):
        await message.answer(EMAIL_USAGE)
        return
    email = token.strip()
    refusal = await guard.check(message, db, "email", email)
    if refusal:
        await message.answer(refusal)
        return

    body, findings, sources, keys = await collect_email(email, holehe=False)
    useful = any(findings.get(k) for k in ("gravatar", "github", "breaches", "hunter"))
    next_steps = []
    if not useful:
        local = email.split("@")[0]
        next_steps = [
            f"<code>/holehe {esc(email)}</code> for site registrations",
            f"<code>/investigate {esc(email)}</code> for Holehe plus a handle pivot",
        ]
        if local and not local.isdigit():
            next_steps.append(
                f"<code>/investigate {esc(local)}</code> in case the local part is a handle"
            )
    report = assemble(
        f"📧 <b>Email intelligence</b> — <code>{esc(email)}</code>",
        body[1:] if body and body[0].startswith("📧") else body,
        key_findings=keys,
        sources=sources,
        next_steps=next_steps,
    )
    if message.from_user is not None:
        case_id, edges, digest = await save_case(
            db, message.from_user.id, email.lower(), "email", report, findings
        )
        report += case_footer(case_id, digest, edges, email.lower())
    await message.answer(clip(report), disable_web_page_preview=True)
