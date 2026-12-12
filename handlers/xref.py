"""Cross-reference engine: /groups, /common, /overlap."""
from __future__ import annotations

from aiogram import Router
from aiogram.filters import Command, CommandObject
from aiogram.types import Message

from db import Database
from services import media_intel, similarity
from utils.fmt import ago, clip, display_name, esc, row_chat_ref, user_ref
from utils.resolve import resolve_target

router = Router(name="xref")

SIMILAR_USAGE = (
    "🧬 <b>Usage</b>: /similar &lt;@user | id&gt; — or reply to one of their messages.\n"
    "Ranks users by shared chats, writing style (TF cosine over stored text) "
    "and posting hours — three independent signals for spotting associates "
    "and possible alt accounts."
)


@router.message(Command("similar"))
async def cmd_similar(message: Message, command: CommandObject, db: Database) -> None:
    target = await resolve_target(db, command.args, message.reply_to_message)
    if target is None or target.kind != "user":
        await message.answer(SIMILAR_USAGE)
        return

    rows = await db.similar_users(target.id, limit=10)
    if not rows:
        await message.answer(
            f"🧬 No monitored user shares a chat with {target.label} yet."
        )
        return

    ids = [target.id] + [int(r["id"]) for r in rows]
    samples = await db.recent_user_messages(ids, per_user=250)
    texts: dict[int, list[str]] = {}
    times: dict[int, list[str]] = {}
    for s in samples:
        uid = int(s["user_id"])
        texts.setdefault(uid, []).append(s["text"])
        times.setdefault(uid, []).append(s["ts"])

    target_counts = similarity.term_counts(texts.get(target.id, []))
    target_hist = similarity.hour_histogram(times.get(target.id, []))

    scored = []
    for r in rows:
        uid = int(r["id"])
        union = int(r["total_a"]) + int(r["total_b"]) - int(r["shared"])
        membership = (int(r["shared"]) / union) if union else 0.0
        content = similarity.cosine(
            target_counts, similarity.term_counts(texts.get(uid, []))
        )
        timing = similarity.histogram_overlap(
            target_hist, similarity.hour_histogram(times.get(uid, []))
        )
        scored.append(
            (similarity.combine(membership, content, timing), membership, content, timing, r)
        )
    scored.sort(key=lambda s: s[0], reverse=True)

    lines = [
        f"🧬 <b>Users similar to {target.label}</b> — chats + writing style + posting hours:"
    ]
    for score, membership, content, timing, r in scored:
        lines.append(
            f"  • {user_ref(r['id'], display_name(r['first_name'], r['last_name']))}"
            + (f" · @{esc(r['username'])}" if r["username"] else "")
            + f" — <b>{score * 100:.0f}%</b> "
            f"(chats {membership * 100:.0f}% · text {similarity.percent(content)} · "
            f"hours {similarity.percent(timing)})"
        )

    photo = await db.get_user_photo(target.id)
    if photo:
        matches = []
        for row in await db.all_user_photos():
            if row["user_id"] == target.id:
                continue
            distance = media_intel.hamming(photo["phash"], row["phash"])
            if distance is not None and distance <= 10:
                matches.append((distance, row["user_id"]))
        if matches:
            matches.sort()
            lines.append("\n📸 <b>Identical profile photo</b> (strong alt-account signal):")
            for distance, uid in matches[:5]:
                user = await db.get_user(uid)
                name = (
                    display_name(user["first_name"], user["last_name"])
                    if user else f"user {uid}"
                )
                lines.append(f"  • {user_ref(uid, name)} · distance {distance}")

    if not samples:
        lines.append(
            "\n<i>No stored message text — enable STORE_MESSAGE_TEXT for the "
            "content and timing signals.</i>"
        )
    lines.append(
        "\n<i>Blend: chats 40% · text 40% · hours 20% (weights renormalize when a "
        "signal is missing). Treat as a lead, not proof.</i>"
    )
    await message.answer(clip("\n".join(lines)), disable_web_page_preview=True)


@router.message(Command("connectors"))
async def cmd_connectors(message: Message, command: CommandObject, db: Database) -> None:
    rows = await db.most_connected(15)
    if not rows:
        await message.answer("I haven't seen anyone in monitored chats yet.")
        return

    lines = ["🔗 <b>Top connectors</b> — users seen in the most distinct chats:"]
    for i, r in enumerate(rows, 1):
        lines.append(
            f"  {i}. {user_ref(r['id'], display_name(r['first_name'], r['last_name']))}"
            + (f" · @{esc(r['username'])}" if r["username"] else "")
            + f" — {r['chats']} chat(s) · {r['msgs']} msgs total"
        )
    lines.append(
        "\n<i>These accounts bridge multiple communities — cross-check "
        "with /common and /groups to map how they connect.</i>"
    )
    await message.answer(clip("\n".join(lines)), disable_web_page_preview=True)

STATUS_ICONS = {
    "creator": "👑",
    "administrator": "🛡",
    "member": "👤",
    "restricted": "⛔",
    "left": "💤",
    "kicked": "⛔",
}

COMMON_USAGE = (
    "🔗 <b>Usage</b>: /common &lt;userA&gt; &lt;userB&gt;\n"
    "Both can be @username, numeric ID, or use it as a reply to userA "
    "and pass userB as the argument.\n"
    "Finds monitored chats where both users were seen."
)

OVERLAP_USAGE = (
    "🔗 <b>Usage</b>: /overlap &lt;chatA&gt; &lt;chatB&gt;\n"
    "Both can be @username or numeric ID. Finds users I've seen in BOTH chats."
)

ONLY_KNOWN_NOTE = (
    "\nℹ️ Cross-referencing works over what I have observed — "
    "chats I'm in and users active/seen there. The Bot API cannot enumerate "
    "complete member lists."
)


@router.message(Command("groups"))
async def cmd_groups(message: Message, command: CommandObject, db: Database) -> None:
    target = await resolve_target(db, command.args, message.reply_to_message)
    if target is None or target.kind != "user":
        await message.answer(
            "👥 <b>Usage</b>: /groups &lt;@username | id&gt; — or reply to a user's message."
        )
        return

    rows = await db.user_chats(target.id, 25)
    if not rows:
        await message.answer(f"I haven't seen {target.label} in any chat yet.")
        return

    lines = [f"👥 {target.label} was <b>seen in {len(rows)} chat(s)</b>:"]
    for r in rows:
        icon = STATUS_ICONS.get(r["status"], "·")
        lines.append(
            f"  {icon} {row_chat_ref(r)} · {r['msg_count']} msgs · {ago(r['last_seen'])}"
        )
    await message.answer(clip("\n".join(lines)), disable_web_page_preview=True)


@router.message(Command("common"))
async def cmd_common(message: Message, command: CommandObject, db: Database) -> None:
    args = (command.args or "").split()
    if len(args) < 2 and not message.reply_to_message:
        await message.answer(COMMON_USAGE)
        return

    if len(args) >= 2:
        a = await resolve_target(db, args[0], None)
        b = await resolve_target(db, args[1], None)
    else:  # reply + one argument
        a = await resolve_target(db, None, message.reply_to_message)
        b = await resolve_target(db, args[0] if args else None, None)

    for t in (a, b):
        if t is None:
            await message.answer(
                "❓ One of those targets is unknown to me. I can only cross-reference "
                "users I've seen (@username, numeric ID, or reply).\n\n" + COMMON_USAGE
            )
            return
        if t.kind != "user":
            await message.answer("Both targets must be users — for chats use /overlap.")
            return

    rows = await db.common_chats(a.id, b.id)
    if not rows:
        await message.answer(
            f"🔗 {a.label} and {b.label} share <b>no monitored chat</b>." + ONLY_KNOWN_NOTE
        )
        return

    lines = [f"🔗 {a.label} and {b.label} share <b>{len(rows)} monitored chat(s)</b>:"]
    for r in rows:
        lines.append(
            f"  • {row_chat_ref(r)} — "
            f"{esc(r['status_a'])}/{esc(r['status_b'])} · seen {ago(r['last_seen_a'])} / {ago(r['last_seen_b'])}"
        )
    await message.answer(clip("\n".join(lines) + ONLY_KNOWN_NOTE), disable_web_page_preview=True)


@router.message(Command("overlap"))
async def cmd_overlap(message: Message, command: CommandObject, db: Database) -> None:
    args = (command.args or "").split()
    if len(args) < 2:
        await message.answer(OVERLAP_USAGE)
        return

    a = await resolve_target(db, args[0], None)
    b = await resolve_target(db, args[1], None)
    for t in (a, b):
        if t is None:
            await message.answer(
                "❓ One of those chats is unknown to me. Both chats must be chats I'm in "
                "(@username or numeric ID).\n\n" + OVERLAP_USAGE
            )
            return
        if t.kind != "chat":
            await message.answer("Both targets must be chats — for users use /common.")
            return

    rows = await db.overlap(a.id, b.id, limit=40)
    if not rows:
        await message.answer(
            f"🔗 No known shared member between {a.label} and {b.label}." + ONLY_KNOWN_NOTE
        )
        return

    lines = [
        f"🔗 {a.label} and {b.label} share <b>{len(rows)} member(s)</b> "
        "(that I've seen, newest-activity first):"
    ]
    for r in rows:
        lines.append(
            f"  • {user_ref(r['id'], display_name(r['first_name'], r['last_name']))}"
            + (f" · @{esc(r['username'])}" if r["username"] else "")
            + f" — {r['msgs_a']}/{r['msgs_b']} msgs"
        )
    await message.answer(clip("\n".join(lines) + ONLY_KNOWN_NOTE), disable_web_page_preview=True)
