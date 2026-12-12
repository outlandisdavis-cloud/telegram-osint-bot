"""Scheduled infrastructure re-checks: domains, IPs, emails and phone metadata.

/recheck for usernames answers "did a profile appear or vanish". This module
does the same for infrastructure, where changes are often the signal:
nameserver or registrar changes (transfer/hijack), new open ports or CVEs,
mail hosting changes, a new Wayback capture, new GitHub accounts on an email.

Snapshots are stored as one JSON object per watch; diff() renders the changes
as short human lines for the alert.
"""
from __future__ import annotations

import asyncio
import json
import logging

from aiogram import Bot

import config
from db import Database
from services import contact_intel, web_intel
from utils.fmt import esc

LOG = logging.getLogger("infra")

INITIAL_DELAY_SECONDS = 900

# Fields that change without meaning anything for the investigation.
_IGNORED_KEYS = frozenset({"checked_at"})


def classify(text: str) -> tuple[str, str] | None:
    """Infer an infrastructure target kind; None for usernames/free text."""
    raw = (text or "").strip()
    if not raw or " " in raw:
        return None
    # t.me/telegram.me links are Telegram handles, not domains.
    if "t.me/" in raw.lower() or "telegram.me/" in raw.lower():
        return None
    if contact_intel.valid_email(raw):
        return ("email", raw.lower())
    if web_intel.is_ip(raw):
        return ("ip", raw)
    if "." in raw:
        domain = web_intel.extract_domain(raw)
        if domain:
            return ("domain", domain)
    digits = "".join(c for c in raw if c.isdigit())
    if raw.startswith("+") and 7 <= len(digits) <= 15:
        return ("phone", f"+{digits}")
    return None


async def snapshot(kind: str, target: str) -> dict:
    """Current, comparable facts about one infrastructure target."""
    out: dict = {}
    try:
        if kind == "domain":
            rdap, mx, wayback, auth = await asyncio.gather(
                web_intel.fetch_rdap(target),
                web_intel.fetch_dns_mx(target),
                web_intel.fetch_wayback(target),
                web_intel.fetch_mail_auth(target),
            )
            if rdap:
                out["registrar"] = rdap.get("registrar")
                out["created"] = rdap.get("created")
                out["expires"] = rdap.get("expires")
                out["nameservers"] = ",".join(sorted(rdap.get("nameservers") or []))
            if mx is not None:
                out["mail_provider"] = web_intel.mail_provider(mx) or (mx[0][1] if mx else "none")
                out["mx_count"] = len(mx)
            if wayback and wayback.get("last"):
                out["wayback_last"] = wayback["last"]
            if auth:
                out["dmarc_policy"] = auth.get("dmarc_policy") or "none"
                out["spf"] = bool(auth.get("spf"))
        elif kind == "ip":
            geo, db_tags, abuse = await asyncio.gather(
                web_intel.fetch_ipwho(target),
                web_intel.fetch_internetdb(target),
                web_intel.fetch_abuseipdb(target, config.ABUSEIPDB_API_KEY),
            )
            if geo:
                out["country"] = geo.get("country")
                out["asn"] = geo.get("asn")
                out["org"] = geo.get("org")
            if db_tags:
                out["ports"] = ",".join(str(p) for p in db_tags.get("ports") or [])
                out["vulns"] = ",".join(db_tags.get("vulns") or [])
                out["hostnames"] = ",".join(db_tags.get("hostnames") or [])
            if abuse:
                out["abuse_score"] = abuse.get("score")
        elif kind == "email":
            mx = await web_intel.fetch_dns_mx(target.rsplit("@", 1)[-1])
            grav, github, breaches = await asyncio.gather(
                contact_intel.fetch_gravatar(target),
                contact_intel.fetch_github(target),
                contact_intel.fetch_hibp(target, config.HIBP_API_KEY),
            )
            if mx is not None:
                out["mail_provider"] = web_intel.mail_provider(mx) or "unknown"
            if grav:
                out["gravatar"] = grav.get("display_name") or "profile"
            if github is not None:
                out["github"] = ",".join(sorted(g["login"] or "" for g in github))
            if breaches is not None:
                out["breaches"] = len(breaches)
        elif kind == "phone":
            info = contact_intel.phone_intel(target)
            out["country"] = info.get("country")
            out["carrier"] = info.get("carrier")
            out["line_type"] = info.get("line_type")
            out["valid"] = info.get("valid")
    except Exception:
        LOG.exception("infra snapshot failed for %s %s", kind, target)
    return {k: v for k, v in out.items() if v not in (None, "")}


def diff(old: dict, new: dict) -> list[str]:
    """Human lines for changed/added/removed snapshot fields."""
    lines: list[str] = []
    for key in sorted(set(old) | set(new)):
        if key in _IGNORED_KEYS:
            continue
        before, after = old.get(key), new.get(key)
        if before == after:
            continue
        if before is None:
            lines.append(f"  ➕ {esc(key)}: {esc(after)}")
        elif after is None:
            lines.append(f"  ➖ {esc(key)}: {esc(before)} → gone")
        else:
            lines.append(f"  • {esc(key)}: {esc(before)} → <b>{esc(after)}</b>")
    return lines


async def run_one(db: Database, row) -> tuple[bool, list[str]]:
    """Refresh one watch. Returns (was_baseline, change_lines)."""
    first = row["last_run_ts"] is None
    current = await snapshot(row["kind"], row["target"])
    previous = json.loads(row["snapshot"] or "{}")
    await db.infra_watch_update(row["id"], current)
    if first or not current:
        return True, []
    return False, diff(previous, current)


async def run_all(bot: Bot, db: Database) -> int:
    sent = 0
    for row in await db.infra_watch_all():
        try:
            _first, changes = await run_one(db, row)
        except Exception:
            LOG.exception("infra watch %s failed", row["id"])
            continue
        if changes:
            head = (
                f"🛰 <b>Infrastructure change</b> · {esc(row['kind'])} "
                f"<code>{esc(row['target'])}</code>"
            )
            body = "\n".join(changes[:10])
            if len(changes) > 10:
                body += f"\n  … and {len(changes) - 10} more"
            try:
                await bot.send_message(row["chat_id"], head + "\n" + body, disable_web_page_preview=True)
                sent += 1
            except Exception as e:
                LOG.warning("infra alert to %s failed: %s", row["chat_id"], e)
        await asyncio.sleep(3)
    return sent


async def run_infra_loop(bot: Bot, db: Database) -> None:
    await asyncio.sleep(INITIAL_DELAY_SECONDS)
    while True:
        try:
            await run_all(bot, db)
        except asyncio.CancelledError:
            raise
        except Exception:
            LOG.exception("infra watch pass failed")
        await asyncio.sleep(config.RECHECK_HOURS * 3600)
