"""Basic commands: /start, /help, /id, /stats."""
from __future__ import annotations

import os
import time

from aiogram import Router
from aiogram.filters import Command
from aiogram.types import Message

import config
from db import Database
from services import sources as source_health
from utils.fmt import display_name, esc

router = Router(name="basic")


def _age(ts: float | None, now: float) -> str:
    if not ts:
        return "?"
    secs = max(0, int(now - ts))
    if secs < 60:
        return "just now"
    if secs < 3600:
        return f"{secs // 60}m ago"
    return f"{secs // 3600}h ago"

START_TEXT = (
    "👋 <b>I'm an OSINT collector bot.</b>\n\n"
    "I passively record everything I can legitimately observe in the chats I'm in:\n"
    "  • messages &amp; edits (privacy mode must be OFF — see /help)\n"
    "  • joins, leaves, bans, admin changes (I must be ADMIN for these)\n"
    "  • profile changes: names, usernames, premium status\n\n"
    "…and let you query the collected intelligence:\n"
    "  /whois — everything I know about a user\n"
    "  /chatinfo — group/channel analysis\n"
    "  /common — groups two users share\n"
    "  /overlap — members two chats share\n"
    "  /watch — alerts about a user or chat\n"
    "  /search /similar /connectors /active /digest /export — deeper intel\n\n"
    "⚠️ <b>Setup for full power</b>:\n"
    "  1. @BotFather → /setprivacy → select me → <b>Disable</b>\n"
    "  2. Add me as <b>admin</b> to the groups/channels you monitor\n"
    "  3. Forward me any message to identify its original sender\n\n"
    "All data stays in my local SQLite database. /help lists every command."
)

HELP_TEXT = (
    "📖 <b>Commands</b>\n"
    "  /start — intro &amp; setup\n"
    "  /help — this list\n"
    "  /id — IDs of this chat / a replied user / you\n"
    "  /whois &lt;@user | id | reply&gt; — full dossier on a user "
    "(or just forward me one of their messages)\n"

    "  /chatinfo [&lt;@chat | id&gt;] — group/channel analysis "
    "(no args = the chat you're in)\n"
    "  /groups &lt;user&gt; — chats a user was seen in\n"
    "  /common &lt;userA&gt; &lt;userB&gt; — shared monitored groups\n"
    "  /overlap &lt;chatA&gt; &lt;chatB&gt; — shared known members\n"
    "  /similar &lt;user&gt; — users with shared chat membership (associates/alts)\n"
    "  /connectors — accounts bridging the most chats\n"
    "  /search [&lt;chat&gt;] &lt;query&gt; — search stored message text\n"
    "  /active [days] — global posting leaderboard\n"
    "  /digest [hours] — roll-up of recent collector activity\n"
    "  /export users|chats|members|messages — CSV export\n"
    "  /timeline &lt;user&gt; — names, sightings, posts and cases in one chronology\n"
    "  /pivot &lt;target&gt; — walk the identifier graph from any known identifier\n"
    "  /media (reply) — EXIF/GPS + photo fingerprint of a photo or file\n"
    "  /posts &lt;@channel&gt; [pages] — import a public channel's latest posts\n"
    "  /aliases &lt;username&gt; — near-variants of a handle, checked on Telegram\n"
    "  /lookup &lt;@user | phone | link&gt; — LIVE lookup of anyone on Telegram\n"
    "  /scan &lt;@channel&gt; [limit] — import a public channel's members\n"

    "  /phone &lt;number&gt; — carrier, country, line type + Telegram check\n"
    "  /email &lt;address&gt; — Gravatar, GitHub & breach history\n"
    "  /github &lt;username&gt; — public GitHub profile, repos and activity\n"
    "  /dns &lt;domain&gt; — A, AAAA, MX, NS, TXT and CNAME records\n"
    "  /ip &lt;ip|domain&gt; — GeoIP, ASN, ISP (+ reputation with key)\n"
    "  /domain &lt;domain&gt; — DNS, Wayback history, urlscan, VirusTotal\n"
    "  /btc · /eth &lt;address&gt; — crypto wallet lookups\n"
    "  /bin &lt;digits&gt; — card issuer bank & country\n"
    "  /ddg &lt;query&gt; — quick instant-answer lookups\n"
    "  /sherlock &lt;username&gt; — sweep ~400 social networks\n"
    "  /harvest &lt;domain&gt; — theHarvester: emails, hosts, IPs, people\n"
    "  /holehe &lt;email&gt; — email registrations on 117 sites (no password recovery)\n"
    "  /maigret &lt;username&gt; [top_sites] — username dossier with Maigret\n"
    "  /keys — optional API keys: live status + signup links\n"
    "  /sources — provider health: failing/rate-limited vs. genuinely no data\n"
    "  /forget &lt;target&gt; — erase everything stored about a target (irreversible)\n"
    "\n🧭 <b>Investigations</b>\n"
    "  /investigate &lt;target&gt; — auto-detect the type, run every matching check, save as a case\n"

    "  /cases · /case &lt;id&gt; — list and reopen saved investigations\n"
    "  /graph — entity graph as GEXF (opens in Gephi)\n"
    "  /recheck add|remove|list &lt;username&gt; — re-sweep a username and alert on changes\n"
    "\n⚙️ <b>Operations & governance</b>\n"
    "  /jobs · /cancel &lt;id&gt; — background jobs (scan, sherlock, harvest, investigate)\n"
    "  /purpose &lt;reason&gt; — required before sensitive lookups; logged with each one\n"
    "  /audit — your recent command history\n"
    "  /dnt add|remove|list &lt;target&gt; — do-not-target list (refused by sensitive lookups)\n"

    "  /watch &lt;target&gt; — alert me about changes (in a group: no args = watch it)\n"
    "  /unwatch &lt;target&gt; — stop watching\n"
    "  /watches — your active watches\n"
    "  /stats — collector statistics\n\n"
    "ℹ️ <b>Notes</b>\n"
    "  • I only know users I have <b>seen</b>: in chats I'm in, talking to me, "
    "or via forwarded messages.\n"
    "  • To see all group messages my privacy mode must be DISABLED "
    "(@BotFather → /setprivacy).\n"
    "  • To receive joins/leaves/admin changes I must be an <b>admin</b> of the chat.\n"
    "  • In channels I must be an admin; I log every post.\n"
    "  • Get your numeric ID: /id here, or ask @userinfobot.\n"
    "  • Access mode: <b>{mode}</b>\n"
    "All data comes from what I can observe as a normal chat participant."
)


@router.message(Command("start"))
async def cmd_start(message: Message) -> None:
    await message.answer(START_TEXT)


@router.message(Command("help"))
async def cmd_help(message: Message) -> None:
    mode = "private (admin IDs only)" if config.ACCESS_MODE == "private" else "public (anyone)"
    await message.answer(HELP_TEXT.format(mode=esc(mode)))


@router.message(Command("id"))
async def cmd_id(message: Message) -> None:
    lines: list[str] = []

    if message.reply_to_message is not None and message.reply_to_message.from_user is not None:
        r = message.reply_to_message.from_user
        lines.append(
            f"↩️ Replied-to user: <code>{r.id}</code> · "
            f"{esc(display_name(r.first_name, r.last_name))}"
            + (f" · @{esc(r.username)}" if r.username else "")
        )

    chat = message.chat
    label = chat.title or chat.username or "private chat"
    lines.append(
        f"💬 Chat: <b>{esc(label)}</b> · type {esc(chat.type)} · ID <code>{chat.id}</code>"
    )

    if message.from_user is not None:
        u = message.from_user
        lines.append(
            f"👤 You: <code>{u.id}</code> · {esc(display_name(u.first_name, u.last_name))}"
        )

    await message.answer("\n".join(lines))


@router.message(Command("stats"))
async def cmd_stats(message: Message, db: Database) -> None:
    st = await db.stats()
    size = 0
    if config.DB_PATH != ":memory:" and os.path.exists(config.DB_PATH):
        size = os.path.getsize(config.DB_PATH)

    lines = [
        "📊 <b>Collector statistics</b>",
        f"  👤 users tracked: <b>{st['users']:,}</b> ({st['bots']:,} bots)",
        f"  💬 chats known: <b>{st['groups']:,}</b> groups · <b>{st['channels']:,}</b> channels "
        f"({st['active_chats']:,} still monitored)",
        f"  ✉️ messages recorded: <b>{st['messages']:,}</b>",
        f"  👥 user-chat sightings: <b>{st['sightings']:,}</b>",
        f"  👁 active watches: <b>{st['watches']:,}</b>",
    ]
    if size:
        lines.append(f"  💾 database: {size / 1024:.1f} KB · {esc(config.DB_PATH)}")
    if st["active_chats"] == 0:
        lines.append("\n⚠️ I'm not in any chat right now — add me to groups (as admin) to start collecting.")
    await message.answer("\n".join(lines))


@router.message(Command("sources"))
async def cmd_sources(message: Message) -> None:
    rows = source_health.snapshot()
    now = time.time()
    lines = ["🛰 <b>Provider health</b> — outbound calls since this run started:"]
    if not rows:
        lines.append("  No outbound requests yet.")
    for stat in rows[:30]:
        verdict = source_health.status_label(stat, now)
        icon = "🟢" if verdict == "ok" else ("⚪" if verdict == "unused" else "🔴")
        detail = f"{stat.calls} call(s)"
        if stat.errors:
            detail += f" · {stat.errors} failed"
        if stat.rate_limited:
            detail += f" · {stat.rate_limited} rate-limited"
        if verdict != "ok" and stat.last_error_at:
            detail += f" · {_age(stat.last_error_at, now)}"
        lines.append(f"  {icon} <code>{esc(stat.host)}</code> — {detail}")
        if stat.last_error and verdict != "ok":
            lines.append(f"     <i>{esc(stat.last_error)}</i>")

    enabled = [e["env"] for e in config.OPTIONAL_API_KEYS if getattr(config, e["env"], "")]
    lines.append("")
    lines.append(
        "🔑 optional keys: "
        + (esc(", ".join(enabled)) if enabled else "none set — /keys lists signup links")
    )
    lines.append(
        "ℹ️ A red provider is a <b>failed lookup</b>, not a negative finding: "
        "re-run before you conclude 'no data'."
    )
    await message.answer("\n".join(lines), disable_web_page_preview=True)


@router.message(Command("keys"))
async def cmd_keys(message: Message) -> None:
    lines = ["🔑 <b>Optional API keys</b> — live status & signup links:"]
    for entry in config.OPTIONAL_API_KEYS:
        configured = bool(getattr(config, entry["env"], ""))
        mark = "✅" if configured else "❌"
        lines.append(f"\n{mark} <b>{esc(entry['label'])}</b>")
        lines.append(f"   <i>{esc(entry['cost'])}</i> · set <code>{entry['env']}</code> in .env")
        lines.append(f'   get it: <a href="{esc(entry["url"])}">{esc(entry["url"])}</a>')
    lines.append(
        "\nPaste the key(s) into <code>.env</code> and restart the bot to activate."
    )
    await message.answer("\n".join(lines), disable_web_page_preview=True)
