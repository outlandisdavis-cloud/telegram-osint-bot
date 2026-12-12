"""Update-level collector middleware.

Runs for EVERY update before any routing/handler, and silently records
everything the bot can legitimately observe:

  message / channel_post   -> chats, users, sightings, message metadata
  edited_*                 -> edit timestamps / updated text
  forward_origin           -> the ORIGINAL sender of forwarded content
  chat_member               -> joins, leaves, bans, admin changes
  my_chat_member            -> bot added/removed (pauses monitoring)

It never raises into the handler chain; collection errors are logged only.
"""
from __future__ import annotations

import logging

from aiogram import BaseMiddleware
from aiogram.types import Chat, ChatMemberUpdated, Message, Update, User

import config
from db import Database
from services.alerts import AlertService
from utils.fmt import chat_ref, esc, display_name, user_ref, utcnow

LOG = logging.getLogger("collector")

# GroupAnonymousBot: messages from anonymous group admins appear from this id.
ANON_BOT_ID = 1087968824


_TRANSITIONS = {
    ("left", "member"): "joined",
    ("kicked", "member"): "joined (unbanned)",
    ("left", "administrator"): "joined as admin",
    ("left", "creator"): "joined as owner",
    ("member", "left"): "left",
    ("member", "kicked"): "was removed",
    ("administrator", "member"): "stepped down as admin",
    ("creator", "member"): "no longer the owner",
    ("member", "administrator"): "became an admin",
    ("administrator", "left"): "left (was admin)",
    ("administrator", "kicked"): "was removed (was admin)",
    ("member", "restricted"): "was restricted",
    ("restricted", "member"): "was unrestricted",
    ("restricted", "left"): "left",
    ("member", "creator"): "became the owner",
    ("kicked", "left"): "was unbanned",
    ("left", "kicked"): "was banned",
}


def describe_transition(old: str | None, new: str) -> str:
    if old is None:
        return "joined (first time seen here)"
    if old == new:
        return "updated their membership (permissions/rights changed)"
    return _TRANSITIONS.get((old, new), f"status changed: {old} → {new}")


class CollectorMiddleware(BaseMiddleware):
    def __init__(self, db: Database, alerts: AlertService):
        self.db = db
        self.alerts = alerts

    async def __call__(self, handler, event: Update, data: dict):
        try:
            await self.collect(event)
        except Exception:
            # Never break normal bot operation because of collection issues.
            LOG.exception("collector error on update %s", event.update_id)
        return await handler(event, data)

    # --- dispatch ----------------------------------------------------------------

    async def collect(self, update: Update) -> None:
        now = utcnow()
        if update.message is not None:
            await self._message(update.message, now, edited=False)
        elif update.edited_message is not None:
            await self._message(update.edited_message, now, edited=True)
        elif update.channel_post is not None:
            await self._message(update.channel_post, now, edited=False)
        elif update.edited_channel_post is not None:
            await self._message(update.edited_channel_post, now, edited=True)
        elif update.chat_member is not None:
            await self._chat_member(update.chat_member, now)
        elif update.my_chat_member is not None:
            await self._my_chat_member(update.my_chat_member, now)

    # --- profile ingest ---------------------------------------------------------------

    async def _user(self, user: User, now: str) -> None:
        """Track a user's current profile; fire name-change alerts."""
        change = await self.db.upsert_user(
            user.id,
            first_name=user.first_name,
            last_name=user.last_name,
            username=user.username,
            is_bot=user.is_bot,
            is_premium=bool(user.is_premium),
            now=now,
        )
        if change is not None:
            await self.alerts.user_alert(user.id, f"🏷 <b>Profile changed</b>: {esc(change.text())}")

    async def _observe(self, chat: Chat, user: User, now: str, *, poster: bool) -> None:
        """Track a user AND their sighting in a chat (+ message count if poster)."""
        await self._user(user, now)
        first_sight, _prev = await self.db.record_sighting(chat.id, user.id, revive=True, now=now)
        if first_sight:
            await self.alerts.user_alert(
                user.id,
                f"👀 <b>First time seen</b> in {chat_ref(chat.title, chat.username, chat.id)}",
            )
        if poster:
            await self.db.bump_msg_count(chat.id, user.id)

    # --- messages ------------------------------------------------------------------

    def _text(self, msg: Message) -> str | None:
        if not config.STORE_MESSAGE_TEXT:
            return None
        return (msg.text or msg.caption or "")[: config.TEXT_SNIPPET_LIMIT]

    async def _message(self, msg: Message, now: str, *, edited: bool) -> None:
        chat, user = msg.chat, msg.from_user

        # Private chat: track the user's profile only (no PM content is stored).
        if chat.type == "private":
            if user is not None:
                await self._user(user, now)
                if msg.contact is not None and msg.contact.user_id:
                    await self.db.upsert_user(
                        msg.contact.user_id,
                        first_name=msg.contact.first_name,
                        last_name=msg.contact.last_name,
                        phone=msg.contact.phone_number,
                        now=now,
                    )
            await self._forward_origin(msg, now)
            return

        # group / supergroup / channel
        change = await self.db.upsert_chat(
            chat.id, chat.type, title=chat.title, username=chat.username, now=now
        )
        if change is not None:
            await self.alerts.chat_alert(chat.id, f"🏷 <b>Chat changed</b>: {esc(change.text())}")

        if user is not None:
            await self._observe(chat, user, now, poster=not edited)
        elif msg.sender_chat is not None and msg.sender_chat.type == "channel":
            # Channel posts auto-forwarded into a linked discussion group.
            ch = msg.sender_chat
            ch_change = await self.db.upsert_chat(
                ch.id, "channel", title=ch.title, username=ch.username, now=now
            )
            if ch_change is not None:
                await self.alerts.chat_alert(ch.id, f"🏷 <b>Channel changed</b>: {esc(ch_change.text())}")

        await self._forward_origin(msg, now)

        text = self._text(msg)
        if edited:
            await self.db.mark_edited(chat.id, msg.message_id, now, text)
        else:
            await self.db.record_message(
                chat.id, msg.message_id, user.id if user else None, now, text
            )

        if not edited:
            # Legacy join/leave service messages (chat_member updates may
            # also deliver these — record_sighting is idempotent).
            for member in msg.new_chat_members or []:
                if member is not None:
                    await self._observe(chat, member, now, poster=False)
            if msg.left_chat_member is not None:
                await self._observe(chat, msg.left_chat_member, now, poster=False)

            # Replying to someone is a free sighting of that user.
            rt = msg.reply_to_message
            if (
                rt is not None
                and rt.from_user is not None
                and rt.chat is not None
                and rt.chat.id == chat.id
                and rt.from_user.id != ANON_BOT_ID
            ):
                await self._observe(chat, rt.from_user, now, poster=False)

    async def _forward_origin(self, msg: Message, now: str) -> None:
        """Ingest the ORIGINAL sender of forwarded content (Bot API 7+ origins)."""
        origin = getattr(msg, "forward_origin", None)
        if origin is None:
            return
        try:
            origin_type = origin.type
        except AttributeError:
            return  # aiogram < 3.7 — old forward_from fields; skip.
        if origin_type == "user" and origin.sender_user is not None:
            await self._user(origin.sender_user, now)
        elif origin_type == "channel" and origin.chat is not None:
            c = origin.chat
            change = await self.db.upsert_chat(
                c.id, "channel", title=c.title, username=c.username, now=now
            )
            if change is not None:
                await self.alerts.chat_alert(c.id, f"🏷 <b>Channel changed</b>: {esc(change.text())}")
        elif origin_type == "chat" and origin.sender_chat is not None:
            c = origin.sender_chat
            change = await self.db.upsert_chat(
                c.id, c.type, title=c.title, username=c.username, now=now
            )
            if change is not None:
                await self.alerts.chat_alert(c.id, f"🏷 <b>Chat changed</b>: {esc(change.text())}")
        # "hidden_user": sender is hidden by privacy settings — nothing to store.

    # --- member updates --------------------------------------------------------------

    async def _chat_member(self, cmu: ChatMemberUpdated, now: str) -> None:
        chat = cmu.chat
        change = await self.db.upsert_chat(
            chat.id, chat.type, title=chat.title, username=chat.username, now=now
        )
        if change is not None:
            await self.alerts.chat_alert(chat.id, f"🏷 <b>Chat changed</b>: {esc(change.text())}")

        actor = cmu.from_user
        if actor is not None:
            await self._user(actor, now)
            first, _ = await self.db.record_sighting(chat.id, actor.id, revive=True, now=now)
            if first:
                await self.alerts.user_alert(
                    actor.id,
                    f"👀 <b>First time seen</b> in {chat_ref(chat.title, chat.username, chat.id)}",
                )

        member = cmu.new_chat_member
        target = member.user if member is not None else None
        if target is None:
            return

        await self._user(target, now)
        first, prev = await self.db.record_sighting(
            chat.id, target.id, status=member.status, now=now
        )
        verb = describe_transition(None if first else prev, member.status)
        await self.alerts.user_alert(
            target.id, f"👥 <b>{esc(verb)}</b> in {chat_ref(chat.title, chat.username, chat.id)}"
        )

        if member.status in ("administrator", "creator") and (prev or "") not in (
            "administrator",
            "creator",
        ):
            custom = getattr(member, "custom_title", None)
            extra = f" ({esc(custom)})" if custom else ""
            await self.alerts.chat_alert(
                chat.id,
                f"🛡 <b>New admin</b>: "
                f"{user_ref(target.id, display_name(target.first_name, target.last_name))}{extra}",
            )

    async def _my_chat_member(self, cmu: ChatMemberUpdated, now: str) -> None:
        chat = cmu.chat
        status = cmu.new_chat_member.status
        if status in ("member", "administrator", "creator"):
            await self.db.upsert_chat(
                chat.id, chat.type, title=chat.title, username=chat.username, now=now
            )
            await self.db.set_bot_in_chat(chat.id, True)
            await self.alerts.chat_alert(
                chat.id,
                f"✅ I was added to {chat_ref(chat.title, chat.username, chat.id)} "
                f"as <b>{esc(status)}</b> — monitoring active.",
            )
        else:
            await self.db.set_bot_in_chat(chat.id, False)
            await self.alerts.chat_alert(
                chat.id,
                f"❌ I was removed from this chat (status: <b>{esc(status)}</b>). Monitoring paused.",
            )
