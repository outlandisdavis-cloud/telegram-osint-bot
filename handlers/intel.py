"""Target-driven commands: /search, /timeline, /media."""
from __future__ import annotations

from aiogram import Bot, Router
from aiogram.filters import Command, CommandObject
from aiogram.types import Message

from db import Database
from services import media_intel
from utils.fmt import clip, display_name, esc, short_ts, user_ref
from utils.resolve import resolve_target

router = Router(name="intel")

SEARCH_USAGE = (
    "🔎 <b>Usage</b>: /search &lt;query&gt;\n"
    "Searches public channel posts imported with /posts.\n"
    "Example: /search bitcoin"
)


@router.message(Command("search"))
async def cmd_search(message: Message, command: CommandObject, db: Database) -> None:
    query = (command.args or "").strip()
    if not query:
        await message.answer(SEARCH_USAGE)
        return

    posts = await db.search_public_posts(query, limit=15)
    if not posts:
        await message.answer(
            f"🔎 No imported public posts match <b>{esc(query)}</b>."
            "\nImport a named public channel with /posts to widen the corpus."
        )
        return

    lines = [f"🔎 <b>{len(posts)} match(es)</b> for “{esc(query)}” — newest first:"]
    for p in posts:
        snippet = (p["text"] or "").replace("\n", " ")
        lines.append(
            f"  • {short_ts(p['ts'])} · @{esc(p['handle'])}: "
            f'<a href="{esc(p["url"])}"><i>{esc(snippet[:110])}</i></a>'
        )
    await message.answer(clip("\n".join(lines)), disable_web_page_preview=True)


TIMELINE_USAGE = (
    "🕒 <b>Usage</b>: /timeline &lt;@user | handle | id&gt; — or reply to one of their messages.\n"
    "Merges name changes and saved cases into one chronology.\n"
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
