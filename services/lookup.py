"""Live lookup orchestration: MTProto resolution first, public web preview fallback.

Returns formatted HTML cards; every successful lookup is upserted into the
shared database, so targets start accumulating a footprint immediately.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass

from db import Database
from services import mtproto, web_preview
from utils.fmt import ago, chat_ref, display_name, esc, row_chat_ref, user_ref

LOG = logging.getLogger("lookup")


@dataclass
class LookupResult:
    text: str                # formatted HTML card (+ DB footprint)
    photo: bytes | None      # profile photo, when available
    kind: str                # "user" | "chat" | "channel" | ...
    target_id: int | None


def describe_telethon_status(status) -> str | None:
    """Best-effort last-seen hint (subject to the target's privacy settings)."""
    if status is None:
        return None
    name = type(status).__name__
    if name == "UserStatusOnline":
        return "🟢 <b>online now</b>"
    if name == "UserStatusOffline":
        try:
            return f"🕒 last seen {status.was_online:%Y-%m-%d %H:%M} UTC"
        except Exception:
            return "🕒 offline"
    if name == "UserStatusRecently":
        return "🕒 last seen recently"
    if name == "UserStatusLastWeek":
        return "🕒 last seen within a week"
    if name == "UserStatusLastMonth":
        return "🕒 last seen within a month"
    return None


def user_card(d: dict) -> str:
    """Format an MTProto user dict as an HTML card."""
    name = display_name(d.get("first_name"), d.get("last_name"))
    badges = []
    if d.get("username"):
        badges.append("@" + esc(d["username"]))
    if d.get("premium"):
        badges.append("⭐ premium")
    if d.get("is_bot"):
        badges.append("🤖 bot")

    lines = ["🎯 <b>Live lookup — Telegram user</b>"]
    head = f"👤 <b>{user_ref(d['id'], name)}</b>"
    if badges:
        head += " · " + " · ".join(badges)
    lines.append(head)
    id_line = f"🆔 <code>{d['id']}</code>"
    if d.get("phone"):
        id_line += f" · 📱 <code>{esc(d['phone'])}</code>"
    lines.append(id_line)
    if d.get("about"):
        lines.append(f"📝 {esc(str(d['about'])[:300])}")
    status = describe_telethon_status(d.get("status"))
    if status:
        lines.append(status)
    return "\n".join(lines)


def chat_card(d: dict) -> str:
    """Format an MTProto chat dict as an HTML card."""
    lines = ["🎯 <b>Live lookup — Telegram chat</b>"]
    head = f"{'📢' if d['chat_type'] == 'channel' else '👥'} <b>{esc(d['title'] or '?')}</b>"
    if d.get("username"):
        head += f' · <a href="https://t.me/{esc(d["username"])}">@{esc(d["username"])}</a>'
    lines.append(head)
    ids = f"🆔 <code>{d['id']}</code> · {esc(d['chat_type'])}"
    if d.get("raw_id"):
        ids += f" (raw id: <code>{d['raw_id']}</code>)"
    lines.append(ids)
    if d.get("participants_count"):
        lines.append(f"👥 ~{int(d['participants_count']):,} participants")
    if d.get("about"):
        lines.append(f"📝 {esc(str(d['about'])[:300])}")
    return "\n".join(lines)


async def db_footnote(db: Database, user_id: int) -> str:
    """What our own database already knows about this user."""
    chats = await db.user_chats(user_id, 10)
    if not chats:
        return (
            "💾 <b>DB footprint</b>: none yet — scan their communities with "
            "/scan to cross-reference them against everything collected so far."
        )
    lines = [f"💾 <b>DB footprint</b> — seen in {len(chats)} chat(s):"]
    for c in chats:
        lines.append(
            f"  • {row_chat_ref(c)} — {c['msg_count']} msgs · {ago(c['last_seen'])}"
        )
    return "\n".join(lines)


async def live_lookup(db: Database, username: str) -> LookupResult | None:
    """Resolve any username: MTProto if connected, else public t.me preview."""
    username = username.strip().lstrip("@")
    if not username:
        return None

    if mtproto.client() is not None:
        d = None
        try:
            d = await mtproto.lookup_username(db, username)
        except ValueError:
            # Telethon is authoritative: the entity does not exist.
            return None
        except Exception as e:
            LOG.warning("MTProto lookup failed, falling back to web: %s", e)
        if d is not None:
            if d["type"] == "user":
                text = user_card(d) + "\n\n" + await db_footnote(db, d["id"])
                return LookupResult(text, d.get("photo"), "user", d["id"])
            text = chat_card(d)
            return LookupResult(text, d.get("photo"), d.get("chat_type", "chat"), d["id"])

    # --- fallback: public web preview (no account needed) ---
    preview = await web_preview.fetch_preview(username)
    if preview is None:
        return None

    lines = [
        f"🌐 <b>Public preview</b> of @{esc(username)} "
        "<i>(shallow mode — no MTProto account connected)</i>",
        f"👤 <b>{esc(preview['title'])}</b> · {esc(preview['kind'])}",
    ]
    if preview["description"]:
        lines.append(f"📝 {esc(preview['description'][:300])}")
    if preview["extra"]:
        lines.append(f"👥 {esc(preview['extra'])}")
    if preview["image"]:
        lines.append(f'🖼 <a href="{esc(preview["image"])}">profile photo</a>')
    lines.append(
        "\n⚠️ Connect a user account (scripts/mtproto_login.py) for real IDs, "
        "user bios, phone checks and member scanning."
    )
    return LookupResult("\n".join(lines), None, preview["kind"], None)
