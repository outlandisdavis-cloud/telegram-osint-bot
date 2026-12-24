"""Governance gate for sensitive commands.

Before a sensitive command runs it must pass three checks:
  1. a purpose statement set with /purpose (valid for PURPOSE_TTL_HOURS)
  2. the target is not on the do-not-target list
  3. the operator is under the hourly rate limits (sensitive, and phone imports)

check() returns a refusal message, or None when the command may proceed.
"""
from __future__ import annotations

import re

from aiogram.types import Message

import config
from db import Database
from utils.parse import normalize_identifier

SENSITIVE = frozenset(
    {
        "lookup", "scan", "phone", "email", "whois", "sherlock", "harvest",
        "holehe", "maigret", "investigate", "recheck", "graph", "export", "aliases",
    }
)


_SLASH_COMMAND = re.compile(r"(?:^|\s)/[A-Za-z][\w]*")


def valid_purpose(text: str) -> bool:
    cleaned = (text or "").strip()
    if not (8 <= len(cleaned) <= 200):
        return False
    commands = _SLASH_COMMAND.findall(cleaned)
    # A pasted command list is not a purpose. One incidental /command mention is fine.
    if cleaned.startswith("/") or len(commands) >= 2:
        return False
    return True


async def check(
    message: Message, db: Database, command: str, target: str | None = None
) -> str | None:
    if command not in SENSITIVE or message.from_user is None:
        return None
    actor = message.from_user.id

    purpose = await db.get_purpose(actor, config.PURPOSE_TTL_HOURS)
    if not purpose:
        return (
            "🧾 <b>Purpose required</b>. Sensitive lookups need a full reason, "
            "not just “osint”:\n"
            "<code>/purpose verifying a seller before paying a deposit</code>\n"
            "<code>/purpose job interview</code>\n"
            f"Use 8–200 characters. It is logged with every lookup and lasts {config.PURPOSE_TTL_HOURS}h."
        )

    ident = normalize_identifier(target) if target else ""
    if ident:
        note = await db.dnt_note(ident)
        if note is not None:
            reason = f" ({note})" if note else ""
            return f"🚫 <b>Refused</b>: this identifier is on the do-not-target list{reason}."

    used = await db.audit_count(actor, tuple(SENSITIVE), 1)
    if used > config.GUARD_SENSITIVE_PER_HOUR:
        return (
            f"⏱ Rate limit: {config.GUARD_SENSITIVE_PER_HOUR} sensitive commands per hour. "
            "Try again later."
        )

    is_phone = command == "phone" or ident.startswith("+")
    if is_phone:
        phones = await db.audit_phone_count(actor, 1)
        if phones > config.GUARD_PHONE_PER_HOUR:
            return (
                f"⏱ Phone-check limit reached ({config.GUARD_PHONE_PER_HOUR}/hour). "
                "Contact imports are the riskiest call on Telegram; wait before retrying."
            )
    return None
