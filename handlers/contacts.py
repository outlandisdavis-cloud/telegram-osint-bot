"""Contact OSINT: /phone (offline metadata + optional Numverify cross-check
+ Telegram check) and /email (Gravatar, GitHub, optional HIBP breach check
and Hunter.io deliverability verification)."""
from __future__ import annotations

import asyncio
import logging

import phonenumbers
from aiogram import Router
from aiogram.filters import Command, CommandObject
from aiogram.types import Message

import config
from db import Database
from services import disposable, guard, mtproto, web_intel
from services.contact_intel import (
    fetch_github,
    fetch_gravatar,
    fetch_hibp,
    fetch_hunter,
    fetch_numverify,
    phone_intel,
    valid_email,
)
from services.lookup import db_footnote, user_card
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

    domain = email.rsplit("@", 1)[-1].strip().lower()
    gravatar, github, breaches, mx, hunter, auth, disposable_domain = await asyncio.gather(
        fetch_gravatar(email),
        fetch_github(email),
        fetch_hibp(email, config.HIBP_API_KEY),
        web_intel.fetch_dns_mx(domain),
        fetch_hunter(email, config.HUNTER_IO_KEY),
        web_intel.fetch_mail_auth(domain),
        disposable.is_disposable(domain),
    )

    lines = [f"📧 <b>Email intelligence</b> — <code>{esc(email)}</code>"]
    if mx:
        provider = web_intel.mail_provider(mx)
        label = f" — {esc(provider)}" if provider else ""
        lines.append(f"✉️ domain: <b>{esc(domain)}</b> · {len(mx)} MX{label} ({esc(mx[0][1])})")
    elif mx == []:
        lines.append(
            f"✉️ domain: <b>{esc(domain)}</b> — <b>no MX records</b>: it cannot receive "
            "mail (typo or dead domain?)"
        )
    else:
        lines.append(f"✉️ domain: <b>{esc(domain)}</b> — MX lookup failed")

    if hunter is not None:
        verdict = {
            "deliverable": "✅ deliverable",
            "undeliverable": "❌ undeliverable",
            "risky": "⚠️ risky",
            "unknown": "❔ unknown",
        }.get(hunter["result"], esc(str(hunter["result"])))
        flags = [f for f, on in (("disposable", hunter["disposable"]), ("webmail", hunter["webmail"])) if on]
        flag_str = f" · {', '.join(flags)}" if flags else ""
        lines.append(f"🎯 Hunter: <b>{verdict}</b> · score {esc(hunter['score'])}/100{flag_str}")
    elif config.HUNTER_IO_KEY:
        lines.append("🎯 Hunter: check unavailable right now (rate limit or bad key)")
    else:
        lines.append(
            "🎯 Hunter: not enabled — free key: "
            '<a href="https://hunter.io/api-keys">hunter.io/api-keys</a> '
            "→ set <code>HUNTER_IO_KEY</code>"
        )

    if disposable_domain:
        lines.append("🗑 <b>Domain is a known disposable/temp-mail provider</b>")
    elif disposable.is_free_provider(domain):
        lines.append("🌐 Domain is a free webmail provider")

    if auth:
        spf = (
            f"SPF {auth['spf_all']}" if auth.get("spf_all")
            else ("SPF present" if auth.get("spf") else "no SPF")
        )
        dmarc = (
            f"DMARC p={auth['dmarc_policy']}" if auth.get("dmarc_policy")
            else "no DMARC"
        )
        lines.append(f"🛡 {esc(spf)} · {esc(dmarc)}")

    if gravatar is not None:
        lines.append("")
        lines.append("👤 <b>Gravatar profile found</b>:")
        name = gravatar.get("display_name") or "(unnamed)"
        if gravatar.get("profile_url"):
            lines.append(f'  • <a href="{esc(gravatar["profile_url"])}">{esc(name)}</a>')
        else:
            lines.append(f"  • {esc(name)}")
        if gravatar.get("location"):
            lines.append(f"  • 📍 {esc(gravatar['location'])}")
        if gravatar.get("about"):
            lines.append(f"  • 📝 {esc(str(gravatar['about'])[:200])}")
        if gravatar.get("avatar_url"):
            lines.append(f'  • 🖼 <a href="{esc(gravatar["avatar_url"])}">avatar</a>')
    else:
        lines.append("👤 Gravatar: no public profile for this address")

    lines.append("")
    if github is None:
        lines.append("🐙 GitHub: check unavailable right now (rate limit)")
    elif github:
        lines.append(f"🐙 <b>GitHub: {len(github)} account(s) with this public email</b>:")
        for g in github:
            lines.append(f'  • <a href="{esc(g["url"])}">@{esc(g["login"])}</a>')
    else:
        lines.append("🐙 GitHub: no accounts found")

    lines.append("")
    if breaches is None:
        lines.append(
            '🩹 Breaches: not checked — get a key at '
            '<a href="https://haveibeenpwned.com/API/Key">haveibeenpwned.com</a> '
            '(low-cost) and set <code>HIBP_API_KEY</code>'
        )
    elif not breaches:
        lines.append("🩹 Breaches: ✅ none known on Have I Been Pwned")
    else:
        lines.append(f"🩹 <b>Breaches: found in {len(breaches)}</b>:")
        for b in breaches[:8]:
            when = f" ({b['date']})" if b["date"] else ""
            data = f" — {esc(b['data'])}" if b["data"] else ""
            lines.append(f"  • <b>{esc(b['name'])}</b>{when}{data}")
        if len(breaches) > 8:
            lines.append(f"  … and {len(breaches) - 8} more")

    local_part = email.split("@")[0]
    if local_part and not local_part.isdigit():
        lines.append(
            f"\n💡 Cross-check: try <code>/lookup @{esc(local_part)}</code> "
            "in case they use the same handle on Telegram"
        )

    await message.answer(clip("\n".join(lines)), disable_web_page_preview=True)
