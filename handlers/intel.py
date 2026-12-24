"""Deeper intelligence commands: /search, /active, /digest, /export."""
from __future__ import annotations

import csv
import io
from datetime import datetime, timedelta, timezone

from aiogram import Bot, Router
from aiogram.filters import Command, CommandObject
from aiogram.types import BufferedInputFile, Message

import config
from db import Database
from services import guard, media_intel
from services.digest import build_digest
from utils.fmt import chat_ref, clip, display_name, esc, short_ts, user_ref
from utils.resolve import resolve_target

router = Router(name="intel")

SEARCH_USAGE = (
    "🔎 <b>Usage</b>: /search [&lt;@chat | id&gt;] &lt;query&gt;\n"
    "Searches stored message text (needs STORE_MESSAGE_TEXT=true).\n"
    "Example: /search @mygroup bitcoin"
)

ACTIVE_USAGE = "🔥 <b>Usage</b>: /active [days] — global posting leaderboard, default 7 days."

EXPORT_USAGE = (
    "📤 <b>Usage</b>:\n"
    "  /export users — all tracked users\n"
    "  /export chats — all monitored chats\n"
    "  /export members &lt;@chat | id&gt; — membership of one chat (or run it in that chat)\n"
    "  /export messages [&lt;@chat | id&gt;] — stored messages, newest first (capped at 50k)\n\n"
    "The CSV is delivered right here — mind who else can see this chat."
)


@router.message(Command("search"))
async def cmd_search(message: Message, command: CommandObject, db: Database) -> None:
    if not config.STORE_MESSAGE_TEXT:
        await message.answer(
            "🔒 Message text storage is disabled (STORE_MESSAGE_TEXT=false) — "
            "/search is unavailable."
        )
        return

    tokens = (command.args or "").split()
    chat_id: int | None = None
    if tokens and (tokens[0].startswith("@") or tokens[0].lstrip("-").isdigit()):
        t = await resolve_target(db, tokens[0], None)
        if t is None:
            await message.answer("I don't know that chat.\n\n" + SEARCH_USAGE)
            return
        if t.kind == "user":
            await message.answer(
                f"{t.label} is a <b>user</b> — the optional filter must be a chat.\n\n"
                + SEARCH_USAGE
            )
            return
        chat_id = t.id
        tokens = tokens[1:]

    query = " ".join(tokens)
    if not query:
        await message.answer(SEARCH_USAGE)
        return

    rows = await db.search_messages(query, chat_id=chat_id, limit=15)
    posts = [] if chat_id else await db.search_public_posts(query, limit=5)
    if not rows and not posts:
        await message.answer(
            f"🔎 No stored messages match <b>{esc(query)}</b>."
            "\nImport public channels with /posts to widen the corpus."
        )
        return

    where = f" in {chat_ref(rows[0]['chat_title'], rows[0]['chat_username'], rows[0]['chat_id'])}" if rows and chat_id else ""
    lines = [f"🔎 <b>{len(rows) + len(posts)} match(es)</b> for “{esc(query)}”{where} — newest first:"]
    for r in rows:
        if r["user_id"]:
            sender = user_ref(r["user_id"], display_name(r["first_name"], r["last_name"]))
        else:
            sender = "<i>anonymous/channel</i>"
        snippet = (r["text"] or "").replace("\n", " ")
        lines.append(
            f"  • {short_ts(r['ts'])} · "
            f"{chat_ref(r['chat_title'], r['chat_username'], r['chat_id'])} · "
            f"by {sender}: <i>{esc(snippet[:120])}</i>"
        )
    if posts:
        lines.append("\n📥 <b>Public channel posts</b> (imported with /posts):")
        for p in posts:
            snippet = (p["text"] or "").replace("\n", " ")
            lines.append(
                f"  • {short_ts(p['ts'])} · @{esc(p['handle'])}: "
                f'<a href="{esc(p["url"])}"><i>{esc(snippet[:110])}</i></a>'
            )
    await message.answer(clip("\n".join(lines)), disable_web_page_preview=True)


@router.message(Command("active"))
async def cmd_active(message: Message, command: CommandObject, db: Database) -> None:
    tokens = (command.args or "").split()
    days = 7
    if tokens and tokens[0].isdigit():
        days = max(1, min(90, int(tokens[0])))
    if tokens and not tokens[0].isdigit():
        await message.answer(ACTIVE_USAGE)
        return

    since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
    rows = await db.active_posters(since, limit=10)
    if not rows:
        await message.answer(f"No recorded messages in the last {days} day(s).")
        return

    lines = [f"🔥 <b>Most active posters — last {days}d</b> (all monitored chats):"]
    for i, r in enumerate(rows, 1):
        lines.append(
            f"  {i}. {user_ref(r['id'], display_name(r['first_name'], r['last_name']))}"
            + (f" · @{esc(r['username'])}" if r["username"] else "")
            + f" — {r['cnt']} msgs in {r['chats']} chat(s)"
        )
    await message.answer(clip("\n".join(lines)), disable_web_page_preview=True)


@router.message(Command("digest"))
async def cmd_digest(message: Message, command: CommandObject, db: Database) -> None:
    tokens = (command.args or "").split()
    hours = 24
    if tokens and tokens[0].isdigit():
        hours = max(1, min(24 * 30, int(tokens[0])))
    if tokens and not tokens[0].isdigit():
        await message.answer("📋 <b>Usage</b>: /digest [hours] — default 24.")
        return
    text = await build_digest(db, hours=hours)
    await message.answer(text, disable_web_page_preview=True)


@router.message(Command("export"))
async def cmd_export(message: Message, command: CommandObject, db: Database) -> None:
    tokens = (command.args or "").split()
    if not tokens:
        await message.answer(EXPORT_USAGE)
        return

    refusal = await guard.check(message, db, "export")
    if refusal:
        await message.answer(refusal)
        return
    what = tokens[0].lower()
    args = tokens[1:]
    rows: list = []
    fname_date = datetime.now(timezone.utc).strftime("%Y%m%d")

    if what == "users":
        rows = await db.export_users()
        fname = f"osint-users-{fname_date}.csv"
    elif what == "chats":
        rows = await db.export_chats()
        fname = f"osint-chats-{fname_date}.csv"
    elif what == "members":
        target = await resolve_target(
            db, args[0] if args else None, message.reply_to_message, current_chat=message.chat
        )
        if target is None or target.kind != "chat":
            await message.answer("Which chat?\n\n" + EXPORT_USAGE)
            return
        rows = await db.export_members(target.id)
        fname = f"osint-members-{abs(target.id)}.csv"
    elif what == "messages":
        chat_id: int | None = None
        if args:
            t = await resolve_target(db, args[0], None)
            if t is None or t.kind != "chat":
                await message.answer("Unknown chat filter.\n\n" + EXPORT_USAGE)
                return
            chat_id = t.id
        rows = await db.export_messages(chat_id=chat_id, cap=50_000)
        fname = f"osint-messages-{abs(chat_id) if chat_id else 'all'}.csv"
    else:
        await message.answer(EXPORT_USAGE)
        return

    buf = io.StringIO()
    writer = csv.writer(buf)
    if rows:
        keys = rows[0].keys()
        writer.writerow(keys)
        for r in rows:
            writer.writerow([r[k] for k in keys])
    data = buf.getvalue().encode("utf-8-sig")  # BOM: Excel opens UTF-8 correctly

    capped = what == "messages" and len(rows) == 50_000
    caption = (
        f"📤 {len(rows)} row(s)"
        + (" (newest 50k)" if capped else "")
        + " · collected by your OSINT bot · handle with care"
    )
    await message.answer_document(
        BufferedInputFile(data=data, filename=fname), caption=caption
    )


TIMELINE_USAGE = (
    "🕒 <b>Usage</b>: /timeline &lt;@user | handle | id&gt; — or reply to one of their messages.\n"
    "Merges name changes, sightings, stored posts and saved cases into one chronology.\n"
    "Bare handles work too. If the user is not in the database, saved cases are shown."
)


def _timeline_lines(label: str, events: list[dict]) -> list[str]:
    lines = [
        f"🕒 <b>Timeline</b> — {label} "
        f"({len(events)} event(s), newest first):"
    ]
    for e in events:
        stamp = short_ts(e.get("ts"))
        if e["kind"] == "name":
            name = display_name(e.get("first"), e.get("last"))
            if e.get("username"):
                name += f" (@{e['username']})"
            lines.append(f"  {stamp} · 🏷 {esc(name)}")
        elif e["kind"] == "sighting":
            where = chat_ref(e.get("title"), e.get("username"), e.get("chat_id"))
            lines.append(
                f"  {stamp} · 👀 first seen in {where} ({esc(e.get('status') or 'member')})"
            )
        elif e["kind"] == "message":
            snippet = (e.get("text") or "").replace("\n", " ")[:100]
            lines.append(f"  {stamp} · ✉️ posted: <i>{esc(snippet)}</i>")
        elif e["kind"] == "case":
            lines.append(
                f"  {stamp} · 🧭 investigated as {esc(e.get('case_kind') or 'target')} "
                f"— /case {e['case_id']}"
            )
    return lines


@router.message(Command("timeline"))
async def cmd_timeline(message: Message, command: CommandObject, db: Database) -> None:
    target = await resolve_target(db, command.args, message.reply_to_message)
    if target is not None and target.kind == "user":
        events = await db.user_timeline(target.id, limit=60)
        if not events:
            await message.answer(f"🕒 Nothing recorded for {target.label} yet.")
            return
        await message.answer(
            clip("\n".join(_timeline_lines(target.label, events))),
            disable_web_page_preview=True,
        )
        return

    raw = (command.args or "").strip()
    ident = raw.split()[0].lstrip("@") if raw else ""
    if ident:
        cases = await db.investigations_for_target(ident)
        if cases:
            events = [
                {
                    "ts": row["ts"],
                    "kind": "case",
                    "case_id": row["id"],
                    "case_kind": row["kind"],
                }
                for row in cases
            ]
            await message.answer(
                clip("\n".join(_timeline_lines(f"<code>{esc(ident)}</code>", events))),
                disable_web_page_preview=True,
            )
            return
        if target is None:
            await message.answer(
                f"🕒 Nothing recorded for <code>{esc(ident)}</code> yet.\n"
                "Run <code>/investigate "
                f"{esc(ident)}</code> to create a case, then try /timeline again."
            )
            return

    await message.answer(TIMELINE_USAGE)


MEDIA_USAGE = (
    "🖼 <b>Usage</b>: reply to a photo or file with /media.\n"
    "Extracts EXIF (camera, timestamps, software, GPS) and a perceptual "
    "fingerprint, and compares the fingerprint with known profile photos."
)

EXIF_ORDER = (
    "taken", "modified", "make", "model", "software", "document",
    "width", "height", "exposure", "fnumber", "iso", "focal_length",
    "user_comment",
)


@router.message(Command("media"))
async def cmd_media(message: Message, command: CommandObject, db: Database, bot: Bot) -> None:
    source = message.reply_to_message
    if source is None:
        await message.answer(MEDIA_USAGE)
        return

    file_id: str | None = None
    size: int | None = None
    kind = "file"
    if source.photo:
        file_id, size, kind = source.photo[-1].file_id, source.photo[-1].file_size, "photo"
    elif source.document:
        file_id, size = source.document.file_id, source.document.file_size
        kind = source.document.mime_type or "document"
    elif source.video:
        file_id, size, kind = source.video.file_id, source.video.file_size, "video"
    if file_id is None:
        await message.answer(MEDIA_USAGE)
        return
    if size and size > 15 * 1024 * 1024:
        await message.answer("❗ That file is larger than the 15 MB I can download.")
        return
    if not media_intel.available():
        await message.answer(
            "❗ Image analysis needs Pillow: <code>pip install pillow</code> and restart."
        )
        return

    try:
        tg_file = await bot.get_file(file_id)
        if tg_file.file_size and tg_file.file_size > 15 * 1024 * 1024:
            await message.answer("❗ That file is larger than the 15 MB I can download.")
            return
        buffer = await bot.download_file(tg_file.file_path)
        raw = buffer.read() if hasattr(buffer, "read") else bytes(buffer)
    except Exception as e:
        await message.answer(f"❗ Download failed ({esc(str(e))[:120]}). Try again shortly.")
        return

    exif = media_intel.exif_summary(raw)
    phash = media_intel.dhash(raw)
    lines = [f"🖼 <b>Media intelligence</b> · {esc(kind)} · {len(raw) // 1024} KB"]

    if exif:
        lines.append("📷 <b>EXIF</b>:")
        for key in EXIF_ORDER:
            if key in exif:
                lines.append(f"  • {esc(key)}: {esc(exif[key])}")
        coords = exif.get("gps")
        if coords:
            lines.append(
                f"  • 📍 GPS: <code>{coords[0]}, {coords[1]}</code> · "
                f'<a href="{esc(media_intel.gps_links(coords))}">map</a>'
            )
    else:
        lines.append("📷 No EXIF metadata (stripped by the sender or the platform).")

    if phash:
        lines.append(f"🧬 Fingerprint: <code>{phash}</code>")
        sender = source.from_user
        if sender is not None:
            await db.set_user_photo(sender.id, phash)
        matches = []
        for row in await db.all_user_photos():
            if sender is not None and row["user_id"] == sender.id:
                continue
            distance = media_intel.hamming(phash, row["phash"])
            if distance is not None and distance <= 10:
                matches.append((distance, row["user_id"]))
        if matches:
            matches.sort()
            lines.append("📸 <b>Same photo as</b>:")
            for distance, user_id in matches[:5]:
                user = await db.get_user(user_id)
                name = display_name(user["first_name"], user["last_name"]) if user else f"user {user_id}"
                lines.append(f"  • {user_ref(user_id, name)} · distance {distance}")
    else:
        lines.append("🧬 Not a decodable image — no fingerprint computed.")

    await message.answer(clip("\n".join(lines)), disable_web_page_preview=True)
