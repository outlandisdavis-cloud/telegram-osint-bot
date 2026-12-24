"""One-command investigations: classify a target, run the matching checks in
parallel, and return one HTML report plus a structured findings dict.

The findings dict is what makes a case reusable: it is stored next to the
rendered report (with a hash of that report), written into the entity graph,
and diffed against the previous case for the same target.
"""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass

import phonenumbers

import config
from db import Database
from services import (
    aliases,
    contact_intel,
    disposable,
    github_intel,
    mtproto,
    tooling,
    web_intel,
)
from services.contact_intel import check_hibp, check_hunter
from services.lookup import db_footnote, live_lookup, user_card
from services.report import assemble, format_hibp, source
from services.tooling import ToolError
from services.web_intel import check_abuseipdb, check_virustotal, extract_domain
from utils.fmt import esc
from utils.parse import USERNAME_RE, normalize_identifier, parse_lookup_arg

PIVOT_EMAIL_CAP = 2
PIVOT_HANDLE_CAP = 3


@dataclass
class Target:
    kind: str
    value: str


def classify(raw: str) -> Target | None:
    text = (raw or "").strip()
    if not text:
        return None
    if contact_intel.valid_email(text):
        return Target("email", text.lower())
    if web_intel.BTC_RE.match(text):
        return Target("btc", text)
    if web_intel.ETH_RE.match(text):
        return Target("eth", text)
    if web_intel.is_ip(text):
        return Target("ip", text)
    parsed = parse_lookup_arg(text)
    if parsed is not None:
        kind, value = parsed
        return Target(kind, value)
    domain = extract_domain(text) if "." in text else None
    if domain:
        return Target("domain", domain)
    return None


def diff_findings(old: dict | None, new: dict | None) -> list[tuple[str, object, object]]:
    """(key, before, after) for every field that differs between two cases."""
    old, new = old or {}, new or {}
    skip = {"sources"}
    return [
        (key, old.get(key), new.get(key))
        for key in sorted(set(old) | set(new))
        if key not in skip and old.get(key) != new.get(key)
    ]


def fmt_value(value) -> str:
    if value is None:
        return "—"
    if isinstance(value, (list, tuple)):
        return ", ".join(str(v) for v in value) or "—"
    if isinstance(value, bool):
        return "yes" if value else "no"
    return str(value)


def _note(sources: list[dict], name: str, status: str, reason: str = "") -> None:
    sources.append(source(name, status, reason))


async def _blocked(db: Database, ident: str) -> bool:
    note = await db.dnt_note(normalize_identifier(ident))
    return note is not None


def _username_next_steps(value: str, findings: dict) -> list[str]:
    steps = []
    if not findings.get("exists"):
        steps.append(f"Confirm the spelling, then <code>/lookup @{esc(value)}</code>")
    if not findings.get("github_profile"):
        steps.append(f"<code>/github {esc(value)}</code> if a public GitHub account is plausible")
    if not findings.get("sherlock"):
        steps.append(f"<code>/sherlock {esc(value)}</code> for a full social sweep")
    steps.append(f"<code>/ddg {esc(value)}</code> for a general web search")
    steps.append("If you have an email or phone, run <code>/investigate</code> on that instead")
    return steps


def _email_next_steps(value: str, findings: dict) -> list[str]:
    local = value.split("@")[0]
    steps = []
    if not findings.get("holehe"):
        steps.append(f"<code>/holehe {esc(value)}</code> for site registrations")
    if local and not local.isdigit():
        steps.append(f"<code>/investigate {esc(local)}</code> in case the local part is a handle")
    steps.append(f"<code>/ddg {esc(value)}</code> for pages that mention this address")
    return steps


async def collect_email(value: str, *, holehe: bool = False) -> tuple[list[str], dict, list[dict], list[tuple[str, float | None]]]:
    """Shared email checks used by /email and /investigate."""
    domain = value.rsplit("@", 1)[-1].strip().lower()
    gravatar, github, hibp, mx, hunter, auth, disposable_domain = await asyncio.gather(
        contact_intel.fetch_gravatar(value),
        contact_intel.fetch_github(value),
        check_hibp(value, config.HIBP_API_KEY),
        web_intel.fetch_dns_mx(domain),
        check_hunter(value, config.HUNTER_IO_KEY),
        web_intel.fetch_mail_auth(domain),
        disposable.is_disposable(domain),
    )
    sources: list[dict] = []
    findings: dict = {}
    keys: list[tuple[str, float | None]] = []
    lines = [f"📧 <b>{esc(value)}</b>"]

    _note(sources, "Gravatar", "answered")
    _note(sources, "GitHub", "answered" if github is not None else "failed",
          "" if github is not None else "rate limit or network")
    _note(sources, "MX", "answered" if mx is not None else "failed",
          "" if mx is not None else "lookup failed")
    _note(sources, "mail auth", "answered" if auth is not None else "failed",
          "" if auth is not None else "lookup failed")
    if hibp.status == "answered":
        _note(sources, "HIBP", "answered")
    elif hibp.status == "skipped":
        _note(sources, "HIBP", "skipped", "no key")
    else:
        _note(sources, "HIBP", "failed", hibp.reason)
    if hunter.status == "answered":
        _note(sources, "Hunter", "answered")
    elif hunter.status == "skipped":
        _note(sources, "Hunter", "skipped", "no key")
    else:
        _note(sources, "Hunter", "failed", hunter.reason)

    if mx:
        findings["mail_provider"] = web_intel.mail_provider(mx) or (mx[0][1] if mx else "none")
        provider = web_intel.mail_provider(mx)
        label = f" — {esc(provider)}" if provider else ""
        lines.append(f"✉️ domain: <b>{esc(domain)}</b> · {len(mx)} MX{label} ({esc(mx[0][1])})")
        keys.append((f"Mail host: {esc(findings['mail_provider'])}", 0.8))
    elif mx == []:
        findings["mail_provider"] = "none"
        lines.append(
            f"✉️ domain: <b>{esc(domain)}</b> — <b>no MX records</b>: it cannot receive "
            "mail (typo or dead domain?)"
        )
        keys.append(("Domain has no MX records", 0.8))
    else:
        lines.append(f"✉️ domain: <b>{esc(domain)}</b> — MX lookup failed")

    hunter_data = hunter.data if hunter.answered else None
    if hunter_data is not None:
        findings["hunter"] = hunter_data.get("result")
        verdict = {
            "deliverable": "✅ deliverable",
            "undeliverable": "❌ undeliverable",
            "risky": "⚠️ risky",
            "unknown": "❔ unknown",
        }.get(hunter_data["result"], esc(str(hunter_data["result"])))
        flags = [f for f, on in (("disposable", hunter_data["disposable"]), ("webmail", hunter_data["webmail"])) if on]
        flag_str = f" · {', '.join(flags)}" if flags else ""
        lines.append(f"🎯 Hunter: <b>{verdict}</b> · score {esc(hunter_data['score'])}/100{flag_str}")
        keys.append((f"Hunter: {esc(str(hunter_data['result']))}", 0.7))
    elif hunter.status == "failed":
        lines.append(f"🎯 Hunter: check failed ({esc(hunter.reason or 'provider error')})")
    else:
        lines.append(
            "🎯 Hunter: not enabled — free key: "
            '<a href="https://hunter.io/api-keys">hunter.io/api-keys</a> '
            "→ set <code>HUNTER_IO_KEY</code>"
        )

    if disposable_domain:
        findings["disposable"] = True
        lines.append("🗑 <b>Domain is a known disposable/temp-mail provider</b>")
        keys.append(("Disposable / temp-mail domain", 0.85))
    elif disposable.is_free_provider(domain):
        findings["free_provider"] = True
        lines.append("🌐 Domain is a free webmail provider")

    if auth:
        if auth.get("dmarc_policy"):
            findings["dmarc_policy"] = auth["dmarc_policy"]
        spf = (
            f"SPF {auth['spf_all']}" if auth.get("spf_all")
            else ("SPF present" if auth.get("spf") else "no SPF")
        )
        dmarc = (
            f"DMARC p={auth['dmarc_policy']}" if auth.get("dmarc_policy")
            else "no DMARC"
        )
        lines.append(f"🛡 {esc(spf)} · {esc(dmarc)}")

    if gravatar:
        findings["gravatar"] = gravatar.get("profile_url") or gravatar.get("display_name") or "profile"
        keys.append((f"Gravatar: {esc(gravatar.get('display_name') or 'profile found')}", 0.6))
        lines.append("")
        lines.append("👤 <b>Gravatar profile found</b>:")
        name = gravatar.get("display_name") or "(unnamed)"
        if gravatar.get("profile_url"):
            lines.append(f'  • <a href="{esc(gravatar["profile_url"])}">{esc(name)}</a>')
        else:
            lines.append(f"  • {esc(name)}")
        if gravatar.get("location"):
            lines.append(f"  • 📍 {esc(gravatar['location'])}")
        if gravatar.get("about"):
            lines.append(f"  • 📝 {esc(str(gravatar['about'])[:200])}")
        if gravatar.get("avatar_url"):
            lines.append(f'  • 🖼 <a href="{esc(gravatar["avatar_url"])}">avatar</a>')
    else:
        lines.append("👤 Gravatar: no public profile for this address")

    lines.append("")
    if github is None:
        lines.append("🐙 GitHub: check unavailable right now (rate limit)")
    elif github:
        findings["github"] = [g["login"] for g in github if g.get("login")]
        lines.append(f"🐙 <b>GitHub: {len(github)} account(s) with this public email</b>:")
        for g in github:
            lines.append(f'  • <a href="{esc(g["url"])}">@{esc(g["login"])}</a>')
            keys.append((f"GitHub @{esc(g['login'])} lists this email", 0.7))
    else:
        lines.append("🐙 GitHub: no accounts found")

    lines.append("")
    breaches = hibp.data if hibp.answered else None
    if breaches is not None:
        findings["breaches"] = len(breaches)
        findings["breach_names"] = [b["name"] for b in breaches]
        if any(b.get("passwords") for b in breaches):
            findings["password_exposure"] = True
            keys.append(("Password exposure in breach history", 0.85))
        elif breaches:
            keys.append((f"{len(breaches)} known breach(es)", 0.8))
    lines.extend(
        format_hibp(
            breaches,
            status=hibp.status,
            reason=hibp.reason,
            key_configured=bool(config.HIBP_API_KEY),
        )
    )

    if holehe:
        if not tooling.holehe_available():
            _note(sources, "Holehe", "skipped", "not installed")
            lines.append("📧 Holehe: not installed")
        else:
            try:
                result = await tooling.run_holehe(value)
            except ToolError as e:
                _note(sources, "Holehe", "failed", str(e)[:80])
                lines.append(f"📧 Holehe: check failed ({esc(str(e)[:80])})")
            else:
                _note(sources, "Holehe", "answered")
                sites = result.get("sites") or []
                findings["holehe"] = sites
                if sites:
                    keys.append((f"Holehe: registered on {len(sites)} site(s)", 0.55))
                    shown = ", ".join(esc(s) for s in sites[:12])
                    more = f" (+{len(sites) - 12} more)" if len(sites) > 12 else ""
                    lines.append(f"📧 Holehe registrations ({len(sites)}): {shown}{more}")
                else:
                    lines.append("📧 Holehe: no public registrations reported")
                if result.get("warning"):
                    lines.append(f"⚠️ {esc(result['warning'])}")

    local_part = value.split("@")[0]
    if local_part and not local_part.isdigit():
        lines.append(
            f"\n💡 Cross-check: try <code>/lookup @{esc(local_part)}</code> "
            "in case they use the same handle on Telegram"
        )
    return lines, findings, sources, keys


async def _pivot_email(db: Database, email: str) -> tuple[list[str], dict]:
    if await _blocked(db, email):
        return ([f"🔁 Skipped pivot to {esc(email)} (do-not-target)."], {})
    lines, findings, _sources, _keys = await collect_email(email, holehe=True)
    return ([f"🔁 <b>Pivot · email</b> <code>{esc(email)}</code>", *lines], findings)


async def _pivot_handle(db: Database, handle: str) -> tuple[list[str], dict]:
    if await _blocked(db, handle):
        return ([f"🔁 Skipped pivot to @{esc(handle)} (do-not-target)."], {})
    findings: dict = {"handle": handle}
    lines = [f"🔁 <b>Pivot · handle</b> <code>@{esc(handle)}</code>"]
    tg = await live_lookup(db, handle)
    if tg is None:
        lines.append(f"👤 @{esc(handle)}: no public Telegram presence found.")
    else:
        findings["exists"] = True
        if tg.kind == "user" and tg.target_id:
            findings["telegram_user"] = tg.target_id
        lines.append(tg.text)
    gh = await github_intel.fetch_user(handle)
    if gh:
        findings["github_profile"] = gh["login"]
        label = gh.get("name") or gh["login"]
        lines.append(f"🐙 GitHub: <b>{esc(label)}</b> (@{esc(gh['login'])})")
        if gh.get("location"):
            lines.append(f"  📍 {esc(gh['location'])}")
    else:
        lines.append(f"🐙 GitHub: no public profile for {esc(handle)}")
    return lines, findings


async def _run_username_tools(value: str) -> tuple[dict, dict, list[dict], list[str]]:
    """Sherlock + Maigret. Missing tools are skipped; failures are surfaced."""
    sources: list[dict] = []
    notes: list[str] = []
    sherlock: dict = {}
    maigret: dict = {}

    async def sherlock_job():
        if not tooling.sherlock_available():
            return "skipped", None, "not installed"
        try:
            return "answered", await tooling.run_sherlock(value), ""
        except ToolError as e:
            return "failed", None, str(e)[:80]

    async def maigret_job():
        if not tooling.maigret_available():
            return "skipped", None, "not installed"
        try:
            return "answered", await tooling.run_maigret(value), ""
        except ToolError as e:
            return "failed", None, str(e)[:80]

    (s_status, s_result, s_reason), (m_status, m_result, m_reason) = await asyncio.gather(
        sherlock_job(), maigret_job()
    )
    _note(sources, "Sherlock", s_status, s_reason)
    _note(sources, "Maigret", m_status, m_reason)
    if s_status == "skipped":
        notes.append("🕵️ Sherlock: not installed")
    elif s_status == "failed":
        notes.append(f"🕵️ Sherlock: check failed ({esc(s_reason)})")
    else:
        sherlock = s_result or {}
        if sherlock.get("warning"):
            notes.append(f"⚠️ {esc(sherlock['warning'])}")
    if m_status == "skipped":
        notes.append("🧭 Maigret: not installed")
    elif m_status == "failed":
        notes.append(f"🧭 Maigret: check failed ({esc(m_reason)})")
    else:
        maigret = m_result or {}
        if maigret.get("warning"):
            notes.append(f"⚠️ {esc(maigret['warning'])}")
    return sherlock, maigret, sources, notes


async def _username(db: Database, value: str) -> tuple[list[str], dict, list[dict], list[tuple[str, float | None]], list[str]]:
    sources: list[dict] = []
    findings: dict = {"handle": value, "exists": False}
    keys: list[tuple[str, float | None]] = []
    lines: list[str] = []

    tg_task = live_lookup(db, value)
    gh_task = github_intel.fetch_user(value)
    alias_task = aliases.check_variants(value)
    tools_task = _run_username_tools(value)
    result, github, alias_hits, tools = await asyncio.gather(
        tg_task, gh_task, alias_task, tools_task
    )
    sherlock, maigret, tool_sources, tool_notes = tools

    _note(sources, "Telegram", "answered")
    _note(sources, "GitHub", "answered")
    _note(sources, "aliases", "answered")
    sources.extend(tool_sources)

    if result is None:
        lines.append(f"👤 @{esc(value)}: no public Telegram presence found.")
        keys.append(("No public Telegram presence", 0.9))
    else:
        findings["exists"] = True
        if result.kind == "user" and result.target_id:
            findings["telegram_user"] = result.target_id
        lines.append(result.text)
        keys.append((f"Telegram @{esc(value)} resolved", 0.9))

    if github:
        findings["github_profile"] = github["login"]
        findings["github"] = [github["login"]]
        label = github.get("name") or github["login"]
        lines.append("")
        lines.append(f"🐙 <b>GitHub</b> @{esc(github['login'])} — {esc(label)}")
        if github.get("bio"):
            lines.append(f"  📝 {esc(github['bio'][:220])}")
        detail = " · ".join(
            p for p in (
                f"📍 {github['location']}" if github.get("location") else None,
                f"🏢 {github['company']}" if github.get("company") else None,
            ) if p
        )
        if detail:
            lines.append(f"  {esc(detail)}")
        lines.append(
            f"  👥 {github['followers']:,} followers · {github['public_repos']:,} repos"
        )
        if github.get("created_at"):
            lines.append(f"  📅 joined {esc(github['created_at'][:10])}")
        keys.append((f"GitHub profile @{esc(github['login'])}", 0.7))
        if github.get("email") and contact_intel.valid_email(github["email"]):
            findings.setdefault("emails", []).append(github["email"].lower())
            keys.append((f"Public GitHub email {esc(github['email'])}", 0.7))
        if github.get("twitter_username"):
            findings.setdefault("linked_handles", []).append(github["twitter_username"])
        if github.get("blog"):
            lines.append(f"  🔗 {esc(github['blog'])}")
    else:
        lines.append("")
        lines.append(f"🐙 GitHub: no public profile for {esc(value)}")

    sherlock_found = sherlock.get("found") or []
    if sherlock:
        findings["sherlock"] = [site for site, _url in sherlock_found]
        findings.setdefault("profiles", []).extend(
            {"site": site, "url": url} for site, url in sherlock_found
        )
        lines.append("")
        if sherlock_found:
            keys.append((f"Sherlock: {len(sherlock_found)} claimed profile(s)", 0.5))
            lines.append(f"🕵️ <b>Sherlock</b>: {len(sherlock_found)} profile(s)")
            for site, url in sherlock_found[:12]:
                lines.append(f'  • {esc(site)}: <a href="{esc(url)}">{esc(url)}</a>')
            if len(sherlock_found) > 12:
                lines.append(f"  … and {len(sherlock_found) - 12} more")
        else:
            lines.append("🕵️ Sherlock: no profiles found")

    maigret_found = maigret.get("found") or []
    leads = maigret.get("leads") or {}
    if maigret:
        findings["maigret"] = [item["site"] for item in maigret_found]
        findings.setdefault("profiles", []).extend(maigret_found)
        lines.append("")
        if maigret_found:
            keys.append((f"Maigret: {len(maigret_found)} claimed profile(s)", 0.5))
            lines.append(f"🧭 <b>Maigret</b>: {len(maigret_found)} claimed profile(s)")
            for item in maigret_found[:12]:
                lines.append(
                    f'  • {esc(item["site"])}: <a href="{esc(item["url"])}">{esc(item["url"])}</a>'
                )
            if len(maigret_found) > 12:
                lines.append(f"  … and {len(maigret_found) - 12} more")
        else:
            lines.append("🧭 Maigret: no claimed profiles returned")
        if any(leads.get(k) for k in ("names", "locations", "handles", "emails")):
            lines.append("🔎 <b>Leads extracted from profiles</b> (unverified):")
            if leads.get("names"):
                findings["names"] = leads["names"]
                lines.append("  names: " + ", ".join(esc(n) for n in leads["names"][:6]))
                keys.append((f"Extracted name lead: {esc(leads['names'][0])}", 0.4))
            if leads.get("locations"):
                findings["locations"] = leads["locations"]
                lines.append("  locations: " + ", ".join(esc(n) for n in leads["locations"][:6]))
            if leads.get("handles"):
                findings.setdefault("linked_handles", []).extend(leads["handles"])
                lines.append("  linked handles: " + ", ".join(esc(n) for n in leads["handles"][:8]))
            if leads.get("emails"):
                findings.setdefault("emails", []).extend(
                    e.lower() for e in leads["emails"] if contact_intel.valid_email(e)
                )
                lines.append("  emails: " + ", ".join(esc(n) for n in leads["emails"][:4]))

    lines.extend(tool_notes)

    lines.append("")
    if alias_hits:
        findings["aliases"] = [item["handle"] for item in alias_hits]
        keys.append((f"{len(alias_hits)} Telegram alias variant(s) exist", 0.35))
        lines.append(f"🪞 <b>Handle variants that exist</b> for @{esc(value)}:")
        for item in alias_hits:
            lines.append(
                f"  • @{esc(item['handle'])} · {esc(item['kind'])} · {esc(item['title'])}"
            )
        lines.append("<i>Existing handle ≠ same person — verify before acting on it.</i>")
    else:
        lines.append(f"🪞 No Telegram alias variants of @{esc(value)} resolved.")

    pivot_emails = []
    for email in findings.get("emails") or []:
        email = email.lower()
        if email not in pivot_emails:
            pivot_emails.append(email)
    pivot_handles = []
    origin = value.lower()
    for handle in findings.get("linked_handles") or []:
        cleaned = handle.lstrip("@")
        if USERNAME_RE.match(cleaned) and cleaned.lower() != origin and cleaned.lower() not in {
            h.lower() for h in pivot_handles
        }:
            pivot_handles.append(cleaned)
    for login in findings.get("github") or []:
        if login.lower() != origin and login not in pivot_handles:
            pivot_handles.append(login)

    pivoted = {"emails": [], "handles": []}
    if pivot_emails or pivot_handles:
        lines.append("")
        lines.append("🔁 <b>One pivot round</b> on newly found emails and handles:")
    for email in pivot_emails[:PIVOT_EMAIL_CAP]:
        p_lines, p_findings = await _pivot_email(db, email)
        lines.extend(p_lines)
        pivoted["emails"].append({"value": email, "findings": p_findings})
        if p_findings.get("github"):
            keys.append((f"Pivot {esc(email)} → GitHub {esc(', '.join(p_findings['github']))}", 0.7))
    for handle in pivot_handles[:PIVOT_HANDLE_CAP]:
        p_lines, p_findings = await _pivot_handle(db, handle)
        lines.extend(p_lines)
        pivoted["handles"].append({"value": handle, "findings": p_findings})
    if pivoted["emails"] or pivoted["handles"]:
        findings["pivots"] = pivoted

    useful = any(
        findings.get(k)
        for k in ("exists", "github_profile", "sherlock", "maigret", "aliases", "emails")
    )
    next_steps = [] if useful else _username_next_steps(value, findings)
    if useful and not findings.get("exists"):
        next_steps = [
            f"<code>/lookup @{esc(value)}</code> later in case the Telegram profile appears",
            f"<code>/ddg {esc(value)}</code> for pages that mention this handle",
        ]
    return lines, findings, sources, keys, next_steps


async def _phone(db: Database, value: str) -> tuple[list[str], dict, list[dict], list[tuple[str, float | None]], list[str]]:
    sources: list[dict] = []
    keys: list[tuple[str, float | None]] = []
    try:
        info = contact_intel.phone_intel(value)
    except phonenumbers.NumberParseException:
        return (["📞 Not a parseable phone number."], {}, sources, keys, [])
    _note(sources, "libphonenumber", "answered")
    findings: dict = {
        "country": info["country"],
        "carrier": info["carrier"],
        "line_type": info["line_type"],
        "valid": info["valid"],
    }
    keys.append((f"{esc(info['country'] or '?')} · {esc(info['line_type'])}", 0.8))
    lines = [
        f"📞 <b>{esc(info['international'])}</b> · {esc(info['country'] or '?')}"
        f" · {esc(info['line_type'])}"
        + (f" · {esc(info['carrier'])}" if info["carrier"] else "")
    ]
    if mtproto.client() is not None:
        try:
            tg = await mtproto.lookup_phone(db, value)
        except Exception:
            tg = None
            _note(sources, "Telegram", "failed", "rate limit")
            lines.append("📲 Telegram check failed (rate limit) — retry later.")
        else:
            _note(sources, "Telegram", "answered")
            if tg is None:
                lines.append("📲 Telegram: not registered (or hidden from contact imports).")
            else:
                findings["telegram_user"] = tg["id"]
                keys.append(("Registered on Telegram", 0.9))
                lines.append(user_card(tg))
                lines.append(await db_footnote(db, tg["id"]))
    else:
        _note(sources, "Telegram", "skipped", "MTProto not connected")
        lines.append("📲 Telegram check needs the MTProto account (not connected).")
    next_steps = []
    if not findings.get("telegram_user"):
        next_steps.append("If you know a username or email, run <code>/investigate</code> on that")
    return lines, findings, sources, keys, next_steps


async def _email(db: Database, value: str) -> tuple[list[str], dict, list[dict], list[tuple[str, float | None]], list[str]]:
    lines, findings, sources, keys = await collect_email(value, holehe=True)
    local = value.split("@")[0]
    if local and USERNAME_RE.match(local) and not await _blocked(db, local):
        p_lines, p_findings = await _pivot_handle(db, local)
        lines.append("")
        lines.extend(p_lines)
        findings["pivots"] = {"handles": [{"value": local, "findings": p_findings}]}
        if p_findings.get("exists"):
            keys.append((f"Local part @{esc(local)} exists on Telegram", 0.3))
        _note(sources, "Telegram pivot", "answered")
    useful = any(findings.get(k) for k in ("gravatar", "github", "breaches", "holehe", "hunter"))
    next_steps = [] if useful else _email_next_steps(value, findings)
    return lines, findings, sources, keys, next_steps


async def _domain(domain: str) -> tuple[list[str], dict, list[dict], list[tuple[str, float | None]], list[str]]:
    sources: list[dict] = []
    keys: list[tuple[str, float | None]] = []
    ip = await web_intel.resolve_domain(domain) or ""
    _note(sources, "DNS", "answered" if ip else "failed", "" if ip else "no record")
    geo = await web_intel.fetch_ipwho(ip) if ip else None
    wayback, urlscan, vt, rdap, mx, auth = await asyncio.gather(
        web_intel.fetch_wayback(domain),
        web_intel.fetch_urlscan(domain),
        check_virustotal(domain, config.VIRUSTOTAL_API_KEY),
        web_intel.fetch_rdap(domain),
        web_intel.fetch_dns_mx(domain),
        web_intel.fetch_mail_auth(domain),
    )
    _note(sources, "GeoIP", "answered" if geo else ("skipped" if not ip else "failed"),
          "" if geo or not ip else "lookup failed")
    _note(sources, "Wayback", "answered" if wayback else "failed", "" if wayback else "lookup failed")
    _note(sources, "urlscan", "answered" if urlscan else "failed", "" if urlscan else "lookup failed")
    _note(sources, "RDAP", "answered" if rdap else "failed", "" if rdap else "no record")
    _note(sources, "MX", "answered" if mx is not None else "failed", "" if mx is not None else "lookup failed")
    if vt.status == "answered":
        _note(sources, "VirusTotal", "answered")
    elif vt.status == "skipped":
        _note(sources, "VirusTotal", "skipped", "no key")
    else:
        _note(sources, "VirusTotal", "failed", vt.reason)

    findings: dict = {}
    if ip:
        findings["resolved_ip"] = ip
        keys.append((f"Resolves to {esc(ip)}", 0.9))
    if geo:
        findings["country"] = geo.get("country")
        findings["asn"] = geo.get("asn")
    if rdap:
        findings["registrar"] = rdap.get("registrar")
        findings["created"] = rdap.get("created")
        findings["nameservers"] = rdap.get("nameservers") or []
        if rdap.get("created"):
            keys.append((f"Registered {esc(rdap['created'])}", 0.8))
    if mx is not None:
        findings["mail_provider"] = web_intel.mail_provider(mx) or (mx[0][1] if mx else "none")
    if auth and auth.get("dmarc_policy"):
        findings["dmarc_policy"] = auth["dmarc_policy"]

    lines = [f"🌐 <b>{esc(domain)}</b>" + (f" → <code>{esc(ip)}</code>" if ip else " (no DNS record)")]
    if geo:
        place = " · ".join(p for p in (geo["country"], geo["city"]) if p)
        lines.append(f"🌍 {esc(place)} · {esc(geo['org'] or '')}")
    if rdap and rdap["created"]:
        registrar = f" · {esc(rdap['registrar'])}" if rdap["registrar"] else ""
        lines.append(f"📋 created {esc(rdap['created'])}{registrar}")
    if mx:
        lines.append(f"✉️ mail: {esc(web_intel.mail_provider(mx) or mx[0][1])}")
    elif mx == []:
        lines.append("✉️ mail: none (no MX records)")
    if auth is not None:
        spf = f"SPF {auth['spf_all']}" if auth.get("spf_all") else ("SPF present" if auth.get("spf") else "no SPF")
        dmarc = f"DMARC p={auth['dmarc_policy']}" if auth.get("dmarc_policy") else "no DMARC"
        lines.append(f"🛡 {esc(spf)} · {esc(dmarc)}")
    if wayback and wayback["first"]:
        lines.append(f"🕰 Wayback: first {web_intel.fmt_cdx_ts(wayback['first'])}")
    if urlscan:
        lines.append(f"🔍 urlscan.io: {urlscan['total']:,} public scan(s)")
    vt_data = vt.data if vt.answered else None
    if vt_data is not None:
        findings["vt_malicious"] = vt_data["malicious"]
        lines.append(f"🛡 VirusTotal: {vt_data['malicious']} malicious / {vt_data['harmless']} harmless")
        keys.append((f"VirusTotal malicious: {vt_data['malicious']}", 0.75))
    elif vt.status == "failed":
        lines.append(f"🛡 VirusTotal: check failed ({esc(vt.reason or 'provider error')})")
    elif vt.status == "skipped":
        lines.append("🛡 VirusTotal: not checked (no key)")
    next_steps = [] if ip else [f"Check the spelling, then <code>/dns {esc(domain)}</code>"]
    return lines, findings, sources, keys, next_steps


async def _ip(value: str) -> tuple[list[str], dict, list[dict], list[tuple[str, float | None]], list[str]]:
    sources: list[dict] = []
    keys: list[tuple[str, float | None]] = []
    geo, abuse, db_exposure = await asyncio.gather(
        web_intel.fetch_ipwho(value),
        check_abuseipdb(value, config.ABUSEIPDB_API_KEY),
        web_intel.fetch_internetdb(value),
    )
    _note(sources, "GeoIP", "answered" if geo else "failed", "" if geo else "lookup failed")
    _note(sources, "InternetDB", "answered" if db_exposure else "failed",
          "" if db_exposure else "lookup failed")
    if abuse.status == "answered":
        _note(sources, "AbuseIPDB", "answered")
    elif abuse.status == "skipped":
        _note(sources, "AbuseIPDB", "skipped", "no key")
    else:
        _note(sources, "AbuseIPDB", "failed", abuse.reason)

    findings: dict = {}
    if geo:
        findings["country"] = geo.get("country")
        findings["asn"] = geo.get("asn")
        findings["org"] = geo.get("org")
        keys.append((f"{esc(geo.get('country') or '?')} · {esc(geo.get('org') or '')}", 0.8))
    if db_exposure:
        findings["open_ports"] = db_exposure.get("ports") or []
        findings["vulns"] = db_exposure.get("vulns") or []
        if findings["open_ports"]:
            keys.append((f"{len(findings['open_ports'])} open port(s)", 0.7))
    abuse_data = abuse.data if abuse.answered else None
    if abuse_data:
        findings["abuse_score"] = abuse_data.get("score")

    lines = [f"🌐 <code>{esc(value)}</code>"]
    if geo:
        place = " · ".join(p for p in (geo["country"], geo["region"], geo["city"]) if p)
        org = f" · AS{geo['asn']} {esc(geo['org'] or '')}" if geo["asn"] else ""
        lines.append(f"🌍 {esc(place)}{org}")
    if db_exposure and db_exposure["ports"]:
        ports = ", ".join(str(p) for p in db_exposure["ports"][:12])
        lines.append(f"🛰 open ports: {esc(ports)}")
    if db_exposure and db_exposure["vulns"]:
        lines.append(f"⚠️ known CVEs: {esc(', '.join(db_exposure['vulns'][:5]))}")
    if abuse_data is not None:
        lines.append(
            f"🛡 AbuseIPDB confidence: {abuse_data['score'] or 0}% ({abuse_data['reports'] or 0} reports)"
        )
    elif abuse.status == "failed":
        lines.append(f"🛡 AbuseIPDB: check failed ({esc(abuse.reason or 'provider error')})")
    elif abuse.status == "skipped":
        lines.append("🛡 AbuseIPDB: not checked (no key)")
    return lines, findings, sources, keys, []


async def _btc(value: str) -> tuple[list[str], dict, list[dict], list[tuple[str, float | None]], list[str]]:
    sources: list[dict] = []
    info = await web_intel.fetch_btc(value)
    if info is None:
        _note(sources, "blockchain.info", "failed", "lookup failed")
        return ([f"₿ <code>{esc(value)}</code>: lookup failed."], {}, sources, [], [
            "Retry in a minute — the public explorer rate-limits bursts"
        ])
    _note(sources, "blockchain.info", "answered")
    balance = (info["final_balance"] or 0) / 1e8
    findings = {
        "n_tx": info["n_tx"],
        "balance_btc": round(balance, 8),
        "total_received_btc": round((info["total_received"] or 0) / 1e8, 8),
    }
    keys = [(f"{balance:,.8f} BTC · {info['n_tx']:,} tx", 0.9)]
    lines = [f"₿ <code>{esc(value)}</code>", f"💰 {balance:,.8f} BTC · {info['n_tx']:,} transactions"]

    flow = await web_intel.fetch_btc_counterparties(value)
    if flow:
        _note(sources, "mempool.space", "answered")
        findings["tx_sampled"] = flow["txs"]
        if flow["received_from"]:
            findings["top_senders"] = [addr for addr, _, _ in flow["received_from"][:3]]
        if flow["sent_to"]:
            findings["top_recipients"] = [addr for addr, _, _ in flow["sent_to"][:3]]
        if flow["first_seen"]:
            findings["window_start"] = time.strftime("%Y-%m-%d", time.gmtime(flow["first_seen"]))
            findings["window_end"] = time.strftime("%Y-%m-%d", time.gmtime(flow["last_seen"]))
        if flow["received_from"] or flow["sent_to"]:
            lines.append("🔁 one-hop counterparties (not ownership):")
            for addr, sats, _count in flow["received_from"][:2]:
                lines.append(f"  📥 {sats / 1e8:,.8f} BTC from <code>{esc(addr)}</code>")
            for addr, sats, _count in flow["sent_to"][:2]:
                lines.append(f"  📤 {sats / 1e8:,.8f} BTC to <code>{esc(addr)}</code>")
    else:
        _note(sources, "mempool.space", "failed", "lookup failed")
    return (lines, findings, sources, keys, [])


async def _eth(value: str) -> tuple[list[str], dict, list[dict], list[tuple[str, float | None]], list[str]]:
    sources: list[dict] = []
    rpc = await web_intel.fetch_eth(value)
    if rpc is None:
        _note(sources, "ETH RPC", "failed", "lookup failed")
        return ([f"⟠ <code>{esc(value)}</code>: RPC lookup failed."], {}, sources, [], [
            "Retry shortly — the public RPC may be rate-limiting"
        ])
    _note(sources, "ETH RPC", "answered")
    balance = rpc["balance_wei"] / 1e18
    findings = {"nonce": rpc["nonce"], "balance_eth": round(balance, 6)}
    keys = [(f"{balance:,.6f} ETH · nonce {rpc['nonce']:,}", 0.9)]
    return (
        [
            f"⟠ <code>{esc(value)}</code>",
            f"💰 {balance:,.6f} ETH · {rpc['nonce']:,} outgoing transactions",
        ],
        findings,
        sources,
        keys,
        [],
    )


async def build_report(db: Database, target: Target) -> tuple[str, dict]:
    """Returns (HTML report, structured findings)."""
    handlers = {
        "username": lambda: _username(db, target.value),
        "phone": lambda: _phone(db, target.value),
        "email": lambda: _email(db, target.value),
        "domain": lambda: _domain(target.value),
        "ip": lambda: _ip(target.value),
        "btc": lambda: _btc(target.value),
        "eth": lambda: _eth(target.value),
    }
    lines, findings, sources, keys, next_steps = await handlers[target.kind]()
    findings["sources"] = sources
    header = f"🧭 <b>Investigation</b> · {esc(target.kind)} · <code>{esc(target.value)}</code>"
    report = assemble(
        header, lines, key_findings=keys, sources=sources, next_steps=next_steps
    )
    return report, findings
