"""Basic commands: /start, /help, /id."""
from __future__ import annotations

import time

from aiogram import Router
from aiogram.filters import Command
from aiogram.types import Message

import config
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
    "👋 <b>I'm a target-driven investigative bot.</b>\n\n"
    "Name a target — a username, email, phone, IP, domain, wallet, or Telegram "
    "handle — and I look it up. I do not monitor groups or build profiles of "
    "the people in them.\n\n"
    "Start with:\n"
    "  /investigate &lt;target&gt; — detect the type and run the matching checks\n"
    "  /viz &lt;case id | target&gt; — diagram of that investigation's links\n"
    "  /lookup — live lookup of a named Telegram user, phone, or chat\n"
    "  /whois — dossier for a named Telegram user\n"
    "  /email /phone /ip /domain /btc /eth — identifier lookups\n\n"
    "Forward me a message to identify its original sender. /help lists every command.\n"
    "All data stays in my local SQLite database."
)

HELP_TEXT = (
    "📖 <b>Commands</b>\n"
    "  /start — intro &amp; setup\n"
    "  /help — this list\n"
    "  /id — IDs of this chat / a replied user / you\n"
    "  /whois &lt;@user | id | reply&gt; — lookup of a named Telegram user "
    "(or just forward me one of their messages)\n"

    "  /search &lt;query&gt; — search imported public channel posts\n"
    "  /timeline &lt;user&gt; — names and saved cases in one chronology\n"
    "  /pivot &lt;target&gt; — walk the identifier graph from any known identifier\n"
    "  /media (reply) — EXIF/GPS + photo fingerprint of a photo or file\n"
    "  /posts &lt;@channel&gt; [pages] — import a public channel's latest posts\n"
    "  /aliases &lt;username&gt; — near-variants of a handle, checked on Telegram\n"
    "  /lookup &lt;@user | phone | link&gt; — LIVE lookup of anyone on Telegram\n"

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
    "  /viz &lt;case id | target&gt; — HTML diagram of investigation links\n"
    "  /recheck add|remove|list &lt;username&gt; — re-sweep a username and alert on changes\n"
    "\n⚙️ <b>Operations & governance</b>\n"
    "  /jobs · /cancel &lt;id&gt; — background jobs (sherlock, harvest, investigate)\n"
    "  /purpose &lt;reason&gt; — required before sensitive lookups; logged with each one\n"
    "  /audit — your recent command history\n"
    "  /dnt add|remove|list &lt;target&gt; — do-not-target list (refused by sensitive lookups)\n\n"
    "ℹ️ <b>Notes</b>\n"
    "  • Name a target; I look that target up. I do not collect group members or messages.\n"
    "  • Get your numeric ID: /id here, or ask @userinfobot.\n"
    "  • Access mode: <b>{mode}</b>"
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
