"""Audit middleware: every command an operator sends is recorded before any
handler runs, including commands that are later refused."""
from __future__ import annotations

import logging
from typing import Any, Awaitable, Callable

from aiogram import BaseMiddleware
from aiogram.types import Message

import config
from db import Database

LOG = logging.getLogger("audit")


def command_of(text: str) -> tuple[str, str]:
    """'/phone@bot +1555 x' -> ('phone', '+1555 x')."""
    head, _, rest = text.strip().partition(" ")
    return head[1:].split("@", 1)[0].lower(), rest.strip()


class AuditMiddleware(BaseMiddleware):
    def __init__(self, db: Database):
        self.db = db

    async def __call__(
        self,
        handler: Callable[[Any, dict], Awaitable[Any]],
        event: Message,
        data: dict,
    ) -> Any:
        text = (event.text or "").strip()
        if text.startswith("/") and event.from_user is not None:
            command, args = command_of(text)
            purpose = await self.db.get_purpose(event.from_user.id, config.PURPOSE_TTL_HOURS)
            try:
                await self.db.audit_add(event.from_user.id, command, args, purpose)
            except Exception:
                LOG.exception("audit write failed for %s", command)
        return await handler(event, data)
