"""External OSINT tool commands: /sherlock and /harvest run as background jobs.
Also /jobs (list your jobs) and /cancel <id> (stop one)."""
from __future__ import annotations

import re
import time

from aiogram import Router
from aiogram.filters import Command, CommandObject
from aiogram.types import Message

from db import Database
from services import aliases, guard, public_posts, tooling
from services.jobs import Job, manager
from services.report import case_footer, save_case
from services.tooling import ToolError
from services.web_intel import extract_domain
from utils.fmt import esc, short_ts
from utils.parse import parse_lookup_arg

router = Router(name="tools")

USERNAME_ARG_RE = re.compile(r"^[A-Za-z0-9._-]{3,32}$")

SHERLOCK_USAGE = (
    "🕵️ <b>Usage</b>: /sherlock &lt;username&gt; [sites…]\n"
    "Sweeps ~400 social networks for the username (about a minute).\n"
    "Limit to specific sites by naming them, e.g.:\n"
    "  /sherlock durov github telegram\n"
    "⚠️ Existence checks — expect some false positives."
)

HARVEST_USAGE = (
    "🌾 <b>Usage</b>: /harvest &lt;domain&gt; [sources]\n"
    "Runs theHarvester against a domain: emails, subdomains, IPs, people\n"
    "from public sources. Default keyless set: crtsh, dnsdumpster,\n"
    "duckduckgo, hackertarget, otx, rapiddns, urlscan — or pass your own:\n"
    "  /harvest example.com crtsh,bing"
)

_ICONS = {
    "emails": "📧",
    "hosts": "🌐",
    "ips": "🔢",
    "people": "👤",
    "urls": "🔗",
    "shodan": "📡",
    "social": "🗣",
}


def _tokens(command: CommandObject) -> list[str]:
    return (command.args or "").split()


@router.message(Command("sherlock"))
async def cmd_sherlock(message: Message, command: CommandObject, db: Database) -> None:
    tokens = _tokens(command)
    if not tokens or not USERNAME_ARG_RE.match(tokens[0]):
        await message.answer(SHERLOCK_USAGE)
        return
    username = tokens[0]
    refusal = await guard.check(message, db, "sherlock", username)
    if refusal:
        await message.answer(refusal)
        return
    sites = [t.strip().lstrip("@").lower() for t in tokens[1:] if t.strip()]
    where = f" on {len(sites)} site(s)" if sites else " across ~400 sites"

    async def factory(job: Job):
        started = time.monotonic()
        job.progress = "sweeping"
        try:
            result = await tooling.run_sherlock(username, sites or None)
        except ToolError as e:
            return (f"🕵️ Sherlock failed for <b>{esc(username)}</b>: {esc(str(e)[:200])}", None)
        seconds = time.monotonic() - started
        found = result["found"]
        findings = {
            "handle": username,
            "sherlock": [site for site, _url in found],
            "profiles": [{"site": site, "url": url} for site, url in found],
        }
        if not found:
            report = (
                f"🕵️ <b>{esc(username)}</b>: no profiles found{esc(where)} in {seconds:.0f}s."
            )
            case_id, edges, digest = await save_case(
                db, message.from_user.id, username, "username", report, findings
            )
            return report + case_footer(case_id, digest, edges, username), None
        body = "\n".join(f"{site}: {url}" for site, url in found)
        caption = (
            f"🕵️ Sherlock — <b>{esc(username)}</b>: <b>{len(found)} profile(s)</b>"
            f"{esc(where)} in {seconds:.0f}s\n"
            "⚠️ Existence checks, not verified — expect some false positives."
        )
        if result.get("warning"):
            caption += f"\n⚠️ {esc(result['warning'])}"
        case_id, edges, digest = await save_case(
            db, message.from_user.id, username, "username", caption + "\n" + body, findings
        )
        caption += case_footer(case_id, digest, edges, username)
        return caption, (f"sherlock-{username}.txt", body.encode("utf-8"))

    job = manager.submit(
        message.bot, message.chat.id, message.from_user.id,
        "sherlock", f"sherlock {username}", factory,
    )
    await message.answer(
        f"🕵️ Job #{job.id} queued: sweeping <b>{esc(username)}</b>{esc(where)} "
        f"(about a minute). /cancel {job.id} stops it."
    )


@router.message(Command("harvest"))
async def cmd_harvest(message: Message, command: CommandObject, db: Database) -> None:
    tokens = _tokens(command)
    if not tokens:
        await message.answer(HARVEST_USAGE)
        return
    domain = extract_domain(tokens[0])
    if domain is None:
        await message.answer(HARVEST_USAGE)
        return
    refusal = await guard.check(message, db, "harvest", domain)
    if refusal:
        await message.answer(refusal)
        return
    sources = None
    if len(tokens) > 1:
        sources = ",".join(t.strip().lower().strip(",") for t in tokens[1:] if t.strip())
        sources = sources or None
    src_names = sources or tooling.HARVESTER_DEFAULT_SOURCES

    async def factory(job: Job):
        started = time.monotonic()
        job.progress = "collecting"
        result = await tooling.run_harvester(domain, sources)
        seconds = time.monotonic() - started
        sections = result["sections"]
        head = f"🌾 <b>theHarvester — {esc(domain)}</b> · {result['total']} item(s) in {seconds:.0f}s"

        lines = [head]
        for name, items in sections.items():
            icon = _ICONS.get(name, "•")
            if not items:
                lines.append(f"{icon} {esc(name.capitalize())}: none")
                continue
            shown = ", ".join(esc(i) for i in items[:15])
            more = f" (+{len(items) - 15} more)" if len(items) > 15 else ""
            lines.append(f"{icon} <b>{esc(name.capitalize())}</b> ({len(items)}): {shown}{more}")
        text = "\n".join(lines)
        if len(text) <= 3500:
            return text, None

        summary = [head]
        for name, items in sections.items():
            summary.append(f"{_ICONS.get(name, '•')} {esc(name.capitalize())}: <b>{len(items)}</b>")
        body = "\n".join(
            f"{name.upper()} ({len(items)}):" + ("" if not items else "\n" + "\n".join(items))
            for name, items in sections.items()
        )
        return "\n".join(summary), (f"harvest-{domain}.txt", body.encode("utf-8"))

    job = manager.submit(
        message.bot, message.chat.id, message.from_user.id,
        "harvest", f"harvest {domain}", factory,
    )
    await message.answer(
        f"🌾 Job #{job.id} queued: theHarvester on <b>{esc(domain)}</b> "
        f"(sources: <code>{esc(src_names)}</code>), usually 1–3 minutes. /cancel {job.id} stops it."
    )


POSTS_USAGE = (
    "📥 <b>Usage</b>: /posts &lt;@channel&gt; [pages]\n"
    "Reads the latest posts of a PUBLIC channel from its web preview — no account, "
    "no membership needed (20 posts per page, up to 10 pages).\n"
    "Imported posts become searchable with /search."
)

ALIASES_USAGE = (
    "🪞 <b>Usage</b>: /aliases &lt;username&gt;\n"
    "Generates near-variants of the handle (dots, underscores, digits, prefixes) "
    "and checks which of them exist on Telegram.\n"
    "An existing handle is a lead, not proof it is the same person."
)


@router.message(Command("posts"))
async def cmd_posts(message: Message, command: CommandObject, db: Database) -> None:
    tokens = _tokens(command)
    if not tokens:
        await message.answer(POSTS_USAGE)
        return
    parsed = parse_lookup_arg(tokens[0])
    if parsed is None or parsed[0] != "username":
        await message.answer(POSTS_USAGE)
        return
    handle = parsed[1]
    pages = 1
    if len(tokens) > 1 and tokens[1].isdigit():
        pages = max(1, min(10, int(tokens[1])))

    await message.answer(
        f"📥 Reading up to {pages * 20} recent posts of <b>@{esc(handle)}</b>…"
    )
    posts = await public_posts.fetch_channel_posts(handle, pages)
    if not posts:
        await message.answer(
            f"❓ No public posts found for @{esc(handle)} — the channel may be private, "
            "empty, or not exist."
        )
        return

    inserted = await db.public_posts_add(handle, posts)
    total = await db.public_posts_count(handle)
    lines = [
        f"📥 <b>@{esc(handle)}</b> — {len(posts)} fetched · {inserted} new · "
        f"{total} stored"
    ]
    for post in posts[-5:][::-1]:
        snippet = (post["text"] or "").replace("\n", " ")[:140]
        lines.append(
            f"  • {short_ts(post['ts'])} — {esc(snippet)} "
            f'<a href="{esc(post["url"])}">post</a>'
        )
    lines.append("\n<i>Now searchable with /search.</i>")
    await message.answer("\n".join(lines), disable_web_page_preview=True)


@router.message(Command("aliases"))
async def cmd_aliases(message: Message, command: CommandObject, db: Database) -> None:
    parsed = parse_lookup_arg((command.args or "").strip())
    if parsed is None or parsed[0] != "username":
        await message.answer(ALIASES_USAGE)
        return
    handle = parsed[1]
    refusal = await guard.check(message, db, "aliases", handle)
    if refusal:
        await message.answer(refusal)
        return

    candidates = aliases.variants(handle)
    await message.answer(
        f"🪞 Checking {len(candidates)} near-variant(s) of <b>@{esc(handle)}</b> "
        "against Telegram…"
    )
    found = await aliases.check_variants(handle)
    if not found:
        await message.answer(
            f"🪞 None of the {len(candidates)} variants of @{esc(handle)} resolve to a "
            "Telegram account."
        )
        return

    lines = [f"🪞 <b>Handle variants that exist</b> for @{esc(handle)}:"]
    for item in found:
        lines.append(
            f"  • <a href=\"https://t.me/{esc(item['handle'])}\">@{esc(item['handle'])}</a>"
            f" · {esc(item['kind'])} · {esc(item['title'])}"
        )
    lines.append("\n<i>Existing handle ≠ same person — verify before acting on it.</i>")
    await message.answer("\n".join(lines), disable_web_page_preview=True)


HOLEHE_USAGE = (
    "📧 <b>Usage</b>: /holehe &lt;email&gt;\n"
    "Checks public account registrations for an email across 117 sites.\n"
    "No password-recovery attempts are made (-NP). Usually finishes in seconds."
)

MAIGRET_USAGE = (
    "🧭 <b>Usage</b>: /maigret &lt;username&gt; [top_sites]\n"
    "Collects a username dossier with Maigret. Default: top 100 sites (max 500).\n"
    "Example: /maigret octocat 150"
)


@router.message(Command("holehe"))
async def cmd_holehe(message: Message, command: CommandObject, db: Database) -> None:
    tokens = _tokens(command)
    if not tokens or "@" not in tokens[0]:
        await message.answer(HOLEHE_USAGE)
        return
    email = tokens[0]
    refusal = await guard.check(message, db, "holehe", email)
    if refusal:
        await message.answer(refusal)
        return

    async def factory(job: Job):
        started = time.monotonic()
        job.progress = "checking registrations"
        try:
            result = await tooling.run_holehe(email)
        except ToolError as e:
            return (f"📧 Holehe failed for <b>{esc(email)}</b>: {esc(str(e)[:200])}", None)
        seconds = time.monotonic() - started
        sites = result["sites"]
        checked = result["checked"] or 117
        findings = {"holehe": sites}
        if not sites:
            report = (
                f"📧 <b>{esc(email)}</b>: no public registrations reported "
                f"in {seconds:.0f}s across {checked} sites.\n"
                "<i>No hit is not proof of absence — some sites rate-limit checks.</i>"
            )
            case_id, edges, digest = await save_case(
                db, message.from_user.id, email.lower(), "email", report, findings
            )
            return report + case_footer(case_id, digest, edges, email.lower()), None
        body = "\n".join(sites)
        caption = (
            f"📧 Holehe — <b>{esc(email)}</b>: <b>{len(sites)} registration hit(s)</b> "
            f"across {checked} sites in {seconds:.0f}s"
        )
        if result.get("warning"):
            caption += f"\n⚠️ {esc(result['warning'])}"
        case_id, edges, digest = await save_case(
            db, message.from_user.id, email.lower(), "email", caption + "\n" + body, findings
        )
        caption += case_footer(case_id, digest, edges, email.lower())
        return caption, (f"holehe-{email.replace('@', '_at_')}.txt", body.encode("utf-8"))

    job = manager.submit(
        message.bot, message.chat.id, message.from_user.id,
        "holehe", f"holehe {email}", factory,
    )
    await message.answer(f"📧 Job #{job.id} queued: Holehe on <b>{esc(email)}</b> (a few seconds).")


@router.message(Command("maigret"))
async def cmd_maigret(message: Message, command: CommandObject, db: Database) -> None:
    tokens = _tokens(command)
    if not tokens or not USERNAME_ARG_RE.match(tokens[0]):
        await message.answer(MAIGRET_USAGE)
        return
    username = tokens[0]
    top_sites = 100
    if len(tokens) > 1 and tokens[1].isdigit():
        top_sites = max(1, min(500, int(tokens[1])))
    refusal = await guard.check(message, db, "maigret", username)
    if refusal:
        await message.answer(refusal)
        return

    async def factory(job: Job):
        started = time.monotonic()
        job.progress = f"sweeping top {top_sites} sites"
        try:
            result = await tooling.run_maigret(username, top_sites)
        except ToolError as e:
            return (f"🧭 Maigret failed for <b>{esc(username)}</b>: {esc(str(e)[:200])}", None)
        seconds = time.monotonic() - started
        found = result["found"]
        leads = result.get("leads") or {}
        findings = {
            "handle": username,
            "maigret": [item["site"] for item in found],
            "profiles": found,
            "names": leads.get("names") or [],
            "locations": leads.get("locations") or [],
            "linked_handles": leads.get("handles") or [],
            "emails": leads.get("emails") or [],
        }
        has_leads = any(leads.get(k) for k in ("names", "locations", "handles", "emails"))
        if not found:
            report = (
                f"🧭 <b>{esc(username)}</b>: no claimed profiles returned "
                f"in {seconds:.0f}s (top {top_sites} sites)."
            )
            case_id, edges, digest = await save_case(
                db, message.from_user.id, username, "username", report, findings
            )
            return report + case_footer(case_id, digest, edges, username), None
        body = "\n".join(f"{item['site']}: {item['url']}" for item in found)
        caption = (
            f"🧭 Maigret — <b>{esc(username)}</b>: <b>{len(found)} claimed profile(s)</b> "
            f"in {seconds:.0f}s (top {top_sites} sites)\n"
            "⚠️ Claimed profiles are leads, not proof of a common owner."
        )
        if has_leads:
            caption += "\n🔎 Leads extracted from profiles (unverified):"
            if leads.get("names"):
                caption += "\n  names: " + ", ".join(esc(n) for n in leads["names"][:6])
            if leads.get("locations"):
                caption += "\n  locations: " + ", ".join(esc(n) for n in leads["locations"][:6])
            if leads.get("handles"):
                caption += "\n  linked handles: " + ", ".join(esc(n) for n in leads["handles"][:8])
            if leads.get("emails"):
                caption += "\n  emails: " + ", ".join(esc(n) for n in leads["emails"][:4])
        if result.get("warning"):
            caption += f"\n⚠️ {esc(result['warning'])}"
        case_id, edges, digest = await save_case(
            db, message.from_user.id, username, "username",
            caption + "\n" + body, findings,
        )
        caption += case_footer(case_id, digest, edges, username)
        return caption, (f"maigret-{username}.txt", body.encode("utf-8"))

    job = manager.submit(
        message.bot, message.chat.id, message.from_user.id,
        "maigret", f"maigret {username}", factory,
    )
    await message.answer(
        f"🧭 Job #{job.id} queued: Maigret on <b>{esc(username)}</b> "
        f"(top {top_sites} sites). /cancel {job.id} stops it."
    )


@router.message(Command("jobs"))
async def cmd_jobs(message: Message) -> None:
    if message.from_user is None:
        return
    jobs = manager.list(message.from_user.id)
    if not jobs:
        await message.answer("🗂 No jobs yet. Start one with /sherlock, /harvest or /investigate.")
        return
    lines = ["🗂 <b>Your jobs</b> (newest first):"]
    for j in jobs:
        progress = f" — {esc(j.progress)}" if j.progress and j.status == "running" else ""
        lines.append(f"  #{j.id} [{j.status}] {esc(j.title)}{progress}")
    await message.answer("\n".join(lines))


@router.message(Command("cancel"))
async def cmd_cancel(message: Message, command: CommandObject) -> None:
    if message.from_user is None:
        return
    raw = (command.args or "").strip()
    if not raw.isdigit():
        await message.answer("⏹ <b>Usage</b>: /cancel &lt;job id&gt; — see /jobs for ids.")
        return
    if manager.cancel(int(raw), message.from_user.id):
        await message.answer(f"⏹ Cancelling job #{raw}…")
    else:
        await message.answer(f"No running job #{raw} of yours to cancel.")
