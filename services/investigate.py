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
from services import contact_intel, mtproto, web_intel
from services.lookup import db_footnote, live_lookup, user_card
from services.web_intel import extract_domain
from utils.fmt import esc
from utils.parse import parse_lookup_arg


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
    return [
        (key, old.get(key), new.get(key))
        for key in sorted(set(old) | set(new))
        if old.get(key) != new.get(key)
    ]


def fmt_value(value) -> str:
    if value is None:
        return "—"
    if isinstance(value, (list, tuple)):
        return ", ".join(str(v) for v in value) or "—"
    if isinstance(value, bool):
        return "yes" if value else "no"
    return str(value)


async def _username(db: Database, value: str) -> tuple[list[str], dict]:
    result = await live_lookup(db, value)
    if result is None:
        return (
            [f"👤 @{esc(value)}: no public Telegram presence found."],
            {"handle": value, "exists": False},
        )
    findings: dict = {"handle": value, "exists": True}
    if result.kind == "user" and result.target_id:
        findings["telegram_user"] = result.target_id
    lines = [result.text, f"🔎 For a 400-site sweep run /sherlock {esc(value)} (queued as a job)."]
    return lines, findings


async def _phone(db: Database, value: str) -> tuple[list[str], dict]:
    try:
        info = contact_intel.phone_intel(value)
    except phonenumbers.NumberParseException:
        return (["📞 Not a parseable phone number."], {})
    findings: dict = {
        "country": info["country"],
        "carrier": info["carrier"],
        "line_type": info["line_type"],
        "valid": info["valid"],
    }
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
            lines.append("📲 Telegram check failed (rate limit) — retry later.")
        else:
            if tg is None:
                lines.append("📲 Telegram: not registered (or hidden from contact imports).")
            else:
                findings["telegram_user"] = tg["id"]
                lines.append(user_card(tg))
                lines.append(await db_footnote(db, tg["id"]))
    else:
        lines.append("📲 Telegram check needs the MTProto account (not connected).")
    return lines, findings


async def _email(value: str) -> tuple[list[str], dict]:
    gravatar, github, breaches, mx = await asyncio.gather(
        contact_intel.fetch_gravatar(value),
        contact_intel.fetch_github(value),
        contact_intel.fetch_hibp(value, config.HIBP_API_KEY),
        web_intel.fetch_dns_mx(value.rsplit("@", 1)[-1]),
    )
    findings: dict = {}
    if gravatar:
        findings["gravatar"] = gravatar.get("profile_url") or gravatar.get("display_name") or "profile"
    if github:
        findings["github"] = [g["login"] for g in github if g.get("login")]
    if mx is not None:
        findings["mail_provider"] = web_intel.mail_provider(mx) or (mx[0][1] if mx else "none")
    if breaches is not None:
        findings["breaches"] = len(breaches)

    lines = [f"📧 <b>{esc(value)}</b>"]
    if mx:
        lines.append(f"✉️ mail: {esc(web_intel.mail_provider(mx) or mx[0][1])}")
    elif mx == []:
        lines.append("✉️ mail: no MX records (domain cannot receive email)")
    lines.append(
        f"👤 Gravatar: {esc(gravatar.get('display_name') or 'profile found')}"
        if gravatar else "👤 Gravatar: none"
    )
    if github is None:
        lines.append("🐙 GitHub: check unavailable (rate limit)")
    else:
        names = ", ".join(esc(g["login"]) for g in github) or "none"
        lines.append(f"🐙 GitHub accounts: {names}")
    if breaches is None:
        lines.append("🩹 Breaches: not checked (no HIBP key)")
    else:
        lines.append(f"🩹 Breaches: {len(breaches)} known")
    return lines, findings


async def _domain(domain: str) -> tuple[list[str], dict]:
    ip = await web_intel.resolve_domain(domain) or ""
    geo = await web_intel.fetch_ipwho(ip) if ip else None
    wayback, urlscan, vt, rdap, mx, auth = await asyncio.gather(
        web_intel.fetch_wayback(domain),
        web_intel.fetch_urlscan(domain),
        web_intel.fetch_virustotal(domain, config.VIRUSTOTAL_API_KEY),
        web_intel.fetch_rdap(domain),
        web_intel.fetch_dns_mx(domain),
        web_intel.fetch_mail_auth(domain),
    )

    findings: dict = {}
    if ip:
        findings["resolved_ip"] = ip
    if geo:
        findings["country"] = geo.get("country")
        findings["asn"] = geo.get("asn")
    if rdap:
        findings["registrar"] = rdap.get("registrar")
        findings["created"] = rdap.get("created")
        findings["nameservers"] = rdap.get("nameservers") or []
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
    if vt is not None:
        lines.append(f"🛡 VirusTotal: {vt['malicious']} malicious / {vt['harmless']} harmless")
    return lines, findings


async def _ip(value: str) -> tuple[list[str], dict]:
    geo, abuse, db_exposure = await asyncio.gather(
        web_intel.fetch_ipwho(value),
        web_intel.fetch_abuseipdb(value, config.ABUSEIPDB_API_KEY),
        web_intel.fetch_internetdb(value),
    )
    findings: dict = {}
    if geo:
        findings["country"] = geo.get("country")
        findings["asn"] = geo.get("asn")
        findings["org"] = geo.get("org")
    if db_exposure:
        findings["open_ports"] = db_exposure.get("ports") or []
        findings["vulns"] = db_exposure.get("vulns") or []
    if abuse:
        findings["abuse_score"] = abuse.get("score")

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
    if abuse is not None:
        lines.append(f"🛡 AbuseIPDB confidence: {abuse['score'] or 0}% ({abuse['reports'] or 0} reports)")
    return lines, findings


async def _btc(value: str) -> tuple[list[str], dict]:
    info = await web_intel.fetch_btc(value)
    if info is None:
        return ([f"₿ <code>{esc(value)}</code>: lookup failed."], {})
    balance = (info["final_balance"] or 0) / 1e8
    findings = {
        "n_tx": info["n_tx"],
        "balance_btc": round(balance, 8),
        "total_received_btc": round((info["total_received"] or 0) / 1e8, 8),
    }
    lines = [f"₿ <code>{esc(value)}</code>", f"💰 {balance:,.8f} BTC · {info['n_tx']:,} transactions"]

    flow = await web_intel.fetch_btc_counterparties(value)
    if flow:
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
    return (lines, findings)


async def _eth(value: str) -> tuple[list[str], dict]:
    rpc = await web_intel.fetch_eth(value)
    if rpc is None:
        return ([f"⟠ <code>{esc(value)}</code>: RPC lookup failed."], {})
    balance = rpc["balance_wei"] / 1e18
    findings = {"nonce": rpc["nonce"], "balance_eth": round(balance, 6)}
    return (
        [
            f"⟠ <code>{esc(value)}</code>",
            f"💰 {balance:,.6f} ETH · {rpc['nonce']:,} outgoing transactions",
        ],
        findings,
    )


async def build_report(db: Database, target: Target) -> tuple[str, dict]:
    """Returns (HTML report, structured findings)."""
    handlers = {
        "username": lambda: _username(db, target.value),
        "phone": lambda: _phone(db, target.value),
        "email": lambda: _email(target.value),
        "domain": lambda: _domain(target.value),
        "ip": lambda: _ip(target.value),
        "btc": lambda: _btc(target.value),
        "eth": lambda: _eth(target.value),
    }
    lines, findings = await handlers[target.kind]()
    header = f"🧭 <b>Investigation</b> · {esc(target.kind)} · <code>{esc(target.value)}</code>"
    return "\n".join([header, *lines]), findings
