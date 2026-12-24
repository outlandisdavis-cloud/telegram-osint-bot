"""Web & network intelligence commands: /ip, /domain, /btc, /eth, /bin, /ddg.

All keyless providers verified live; optional AbuseIPDB / Shodan /
VirusTotal / Etherscan enrichments activate when their keys are set in .env.
"""
from __future__ import annotations

import asyncio
import logging
import time

from aiogram import Router
from aiogram.filters import Command, CommandObject
from aiogram.types import Message

import config
from services import dns_intel, github_intel, knowledge, prices, web_intel
from services.web_intel import check_abuseipdb, check_virustotal
from utils.fmt import clip, esc

router = Router(name="webintel")

LOG = logging.getLogger("webintel")

IP_USAGE = (
    "🌐 <b>Usage</b>: /ip &lt;ip or domain&gt;\n"
    "GeoIP (country, region, city, ASN, ISP, timezone), Shodan InternetDB "
    "exposure (open ports, hostnames, known CVEs) + optional AbuseIPDB "
    "reputation (ABUSEIPDB_API_KEY) and full Shodan host records "
    "(SHODAN_API_KEY: OS, banners, last scan)."
)
DOMAIN_USAGE = (
    "🌐 <b>Usage</b>: /domain &lt;domain or URL&gt;\n"
    "DNS resolution + GeoIP, RDAP registration (registrar, created/expiry, "
    "nameservers), mail hosting (MX), Wayback Machine history, urlscan.io "
    "public scans, optional VirusTotal when VIRUSTOTAL_API_KEY is set."
)
BTC_USAGE = "₿ <b>Usage</b>: /btc &lt;address&gt; — balance, total received, tx count (blockchain.info)."
ETH_USAGE = (
    "⟠ <b>Usage</b>: /eth &lt;0x-address&gt;\n"
    "Balance + outgoing tx count from a public RPC node; first/last on-chain "
    "activity via Etherscan when ETHERSCAN_API_KEY is set."
)
BIN_USAGE = "💳 <b>Usage</b>: /bin &lt;6-8 digits&gt; — issuing bank, card scheme, country (binlist.net)."
DDG_USAGE = "🔎 <b>Usage</b>: /ddg &lt;query&gt; — DuckDuckGo instant answers (good for quick who-is-X)."


def _first_arg(command: CommandObject) -> str:
    return (command.args or "").strip().split()[0] if (command.args or "").strip() else ""


@router.message(Command("ip"))
async def cmd_ip(message: Message, command: CommandObject) -> None:
    token = _first_arg(command)
    if not token:
        await message.answer(IP_USAGE)
        return

    ip = token
    resolved_from = None
    if not web_intel.is_ip(token):
        domain = web_intel.extract_domain(token)
        if domain is None:
            await message.answer(IP_USAGE)
            return
        resolved_from = domain
        ip = await web_intel.resolve_domain(domain) or ""
        if not ip:
            await message.answer(f"❗ Could not resolve <b>{esc(domain)}</b> (no DNS record or blocked).")
            return

    geo, abuse, shodan, shodan_full = await asyncio.gather(
        web_intel.fetch_ipwho(ip),
        check_abuseipdb(ip, config.ABUSEIPDB_API_KEY),
        web_intel.fetch_internetdb(ip),
        web_intel.fetch_shodan_host(ip, config.SHODAN_API_KEY),
    )

    lines = [f"🌐 <b>IP intelligence</b> — <code>{esc(ip)}</code>"]
    if resolved_from:
        lines.append(f"(resolved from <b>{esc(resolved_from)}</b>)")

    if geo:
        place = " · ".join(
            p for p in (geo["country"], geo["region"], geo["city"]) if p
        )
        flag = f" {geo['flag']}" if geo["flag"] else ""
        lines.append(f"🌍 <b>{esc(place or 'unknown')}{flag}</b>")
        if geo["postal"]:
            lines.append(f"  postal: {esc(geo['postal'])} · coords: {geo['lat']}, {geo['lon']}")
        net = " · ".join(
            p for p in (f"AS{geo['asn']}" if geo["asn"] else None, geo["org"], geo["isp"]) if p
        )
        if net:
            lines.append(f"📡 {esc(net)}")
        if geo["timezone"]:
            lines.append(f"🕒 {esc(geo['timezone'])}")
    else:
        lines.append("⚠️ GeoIP lookup failed (try again shortly).")

    # The keyed full record supersedes keyless InternetDB when both answer.
    exposure = shodan_full if shodan_full is not None else shodan
    if exposure is not None:
        lines.append("")
        source = "Shodan" if shodan_full is not None else "Shodan InternetDB"
        lines.append(f"🛰 <b>{source}</b> — what the internet can see:")
        if exposure["ports"]:
            shown = ", ".join(str(p) for p in exposure["ports"][:12])
            more = f" (+{len(exposure['ports']) - 12} more)" if len(exposure["ports"]) > 12 else ""
            lines.append(f"  🔓 open ports: <b>{esc(shown)}</b>{more}")
        else:
            lines.append("  🔓 open ports: none reported")
        if exposure["hostnames"]:
            lines.append(f"  🌐 hostnames: {esc(', '.join(exposure['hostnames'][:4]))}")
        if exposure["cpes"]:
            lines.append(f"  🧩 software: {esc(', '.join(exposure['cpes'][:4]))}")
        if exposure["tags"]:
            lines.append(f"  🏷 tags: {esc(', '.join(exposure['tags']))}")
        if exposure["vulns"]:
            shown = ", ".join(exposure["vulns"][:5])
            more = f" (+{len(exposure['vulns']) - 5} more)" if len(exposure["vulns"]) > 5 else ""
            lines.append(f"  ⚠️ known CVEs: <b>{esc(shown)}</b>{more}")
        if shodan_full is not None:
            extras = " · ".join(p for p in (shodan_full["os"], shodan_full["org"]) if p)
            if extras:
                lines.append(f"  🖥 {esc(extras)}")
            if shodan_full["last_update"]:
                lines.append(f"  🕒 last scan: {esc(shodan_full['last_update'])}")

    if abuse.answered and abuse.data is not None:
        data = abuse.data
        lines.append("")
        score = data["score"] or 0
        verdict = "🟢 clean" if score < 10 else ("🟡 suspicious" if score < 50 else "🔴 abusive")
        lines.append(
            f"🛡 AbuseIPDB: <b>{verdict}</b> — confidence {score}% · "
            f"{data['reports'] or 0} report(s) in 90d"
        )
        if data["is_tor"]:
            lines.append("   🔁 Tor exit node")
    elif abuse.status == "failed":
        lines.append("")
        lines.append(f"🛡 AbuseIPDB: check failed ({esc(abuse.reason or 'provider error')})")
    else:
        lines.append("")
        lines.append(
            "🛡 IP reputation: not enabled — free key: "
            '<a href="https://www.abuseipdb.com/account/api">abuseipdb.com/account/api</a> '
            "→ set <code>ABUSEIPDB_API_KEY</code>"
        )

    await message.answer(clip("\n".join(lines)), disable_web_page_preview=True)


@router.message(Command("domain"))
async def cmd_domain(message: Message, command: CommandObject) -> None:
    domain = web_intel.extract_domain(_first_arg(command))
    if domain is None:
        await message.answer(DOMAIN_USAGE)
        return

    ip = await web_intel.resolve_domain(domain) or ""
    geo = await web_intel.fetch_ipwho(ip) if ip else None
    wayback, urlscan, vt, rdap, mx, auth = await asyncio.gather(
        web_intel.fetch_wayback(domain),
        web_intel.fetch_urlscan(domain),
        check_virustotal(domain, config.VIRUSTOTAL_API_KEY),
        web_intel.fetch_rdap(domain),
        web_intel.fetch_dns_mx(domain),
        web_intel.fetch_mail_auth(domain),
    )

    lines = [f"🌐 <b>Domain intelligence</b> — <b>{esc(domain)}</b>"]
    if ip:
        lines.append(f"🔧 resolves to <code>{esc(ip)}</code>")
        if geo:
            place = " · ".join(p for p in (geo["country"], geo["region"], geo["city"]) if p)
            org = f" · {esc(geo['org'])}" if geo["org"] else ""
            lines.append(f"🌍 {esc(place or 'unknown')}{geo['flag'] or ''}{org}")
    else:
        lines.append("🔧 does not resolve (no A record / parked / DNS failure)")

    lines.append("")
    if rdap is not None:
        lines.append("📋 <b>Registration (RDAP)</b>:")
        if rdap["registrar"]:
            lines.append(f"  🏢 registrar: {esc(rdap['registrar'])}")
        dates = []
        if rdap["created"]:
            dates.append(f"created {esc(rdap['created'])}")
        if rdap["expires"]:
            dates.append(f"expires {esc(rdap['expires'])}")
        if rdap["updated"]:
            dates.append(f"updated {esc(rdap['updated'])}")
        if dates:
            lines.append("  📅 " + " · ".join(dates))
        if rdap["nameservers"]:
            shown = ", ".join(esc(ns) for ns in rdap["nameservers"][:3])
            more = (
                f" (+{len(rdap['nameservers']) - 3} more)"
                if len(rdap["nameservers"]) > 3
                else ""
            )
            lines.append(f"  🧭 nameservers: {shown}{more}")
        if rdap["status"]:
            lines.append(f"  🔒 status: {esc(', '.join(rdap['status']))}")
    else:
        lines.append("📋 RDAP: no registration record (unregistered name or TLD without RDAP)")

    if mx:
        provider = web_intel.mail_provider(mx)
        label = f" — {esc(provider)}" if provider else ""
        lines.append(f"✉️ mail: <b>{len(mx)} MX</b> · {esc(mx[0][1])}{label}")
    elif mx == []:
        lines.append("✉️ mail: no MX records — this domain does not receive email")
    else:
        lines.append("✉️ mail: MX lookup failed")

    if auth is not None:
        spf = (
            f"SPF {auth['spf_all']}"
            if auth.get("spf_all")
            else ("SPF present" if auth.get("spf") else "no SPF")
        )
        dmarc = (
            f"DMARC p={auth['dmarc_policy']}"
            if auth.get("dmarc_policy")
            else "no DMARC"
        )
        lines.append(f"🛡 mail auth: {esc(spf)} · {esc(dmarc)}")

    lines.append("")
    if wayback:
        lines.append("🕰 <b>Wayback Machine</b>:")
        if wayback["first"]:
            lines.append(f"  first capture: <b>{web_intel.fmt_cdx_ts(wayback['first'])}</b>")
        if wayback["last"]:
            lines.append(
                f"  latest capture: <b>{web_intel.fmt_cdx_ts(wayback['last'])}</b> "
                f'(<a href="{esc(wayback["last_url"])}">view</a>)'
            )
    else:
        lines.append("🕰 Wayback: never archived")

    lines.append("")
    if urlscan:
        lines.append(f"🔍 <b>urlscan.io</b>: {urlscan['total']:,} public scan(s)")
        if urlscan["latest_time"]:
            lines.append(f"  latest: {esc(str(urlscan['latest_time'])[:19])} — {esc(urlscan['latest_page'] or '')}")
        lines.append(f'  <a href="https://urlscan.io/search/#domain:{esc(domain)}">open scans</a>')
    else:
        lines.append("🔍 urlscan.io: lookup failed or none")

    lines.append("")
    if vt.answered and vt.data is not None:
        data = vt.data
        rep = f" · reputation {data['reputation']}" if data["reputation"] is not None else ""
        verdict = (
            "🔴 flagged" if data["malicious"] else ("🟡 suspicious" if data["suspicious"] else "🟢 clean")
        )
        lines.append(
            f"🛡 VirusTotal: <b>{verdict}</b>{rep} — "
            f"{data['malicious']} malicious / {data['suspicious']} suspicious / {data['harmless']} harmless"
        )
    elif vt.status == "failed":
        lines.append(f"🛡 VirusTotal: check failed ({esc(vt.reason or 'provider error')})")
    else:
        lines.append(
            "🛡 VirusTotal: not enabled — free key: "
            '<a href="https://www.virustotal.com/gui/my-apikey">virustotal.com</a> '
            "→ set <code>VIRUSTOTAL_API_KEY</code>"
        )

    await message.answer(clip("\n".join(lines)), disable_web_page_preview=True)


@router.message(Command("btc"))
async def cmd_btc(message: Message, command: CommandObject) -> None:
    token = _first_arg(command)
    if not web_intel.BTC_RE.match(token):
        await message.answer(BTC_USAGE)
        return

    info, spot_prices = await asyncio.gather(
        web_intel.fetch_btc(token), prices.fetch_prices()
    )
    if info is None:
        await message.answer("❗ blockchain.info lookup failed (rate limit or invalid address).")
        return

    to_btc = lambda sats: f"{(sats or 0) / 1e8:,.8f}".rstrip("0").rstrip(".")  # noqa: E731
    lines = [f"₿ <b>Bitcoin address</b> — <code>{esc(token)}</code>"]
    balance_btc = (info['final_balance'] or 0) / 1e8
    lines.append(f"💰 balance: <b>{to_btc(info['final_balance'])} BTC</b>")
    usd = prices.format_usd(balance_btc, spot_prices.get("bitcoin"))
    if usd:
        lines.append(f"💵 ≈ {usd} (BTC ${spot_prices['bitcoin']:,.0f})")
    lines.append(f"📥 received: {to_btc(info['total_received'])} BTC · 📤 sent: {to_btc(info['total_sent'])} BTC")
    lines.append(f"✉️ transactions: <b>{info['n_tx']:,}</b>")

    flow = await web_intel.fetch_btc_counterparties(token)
    if flow and flow["first_seen"]:
        start = time.strftime("%Y-%m-%d", time.gmtime(flow["first_seen"]))
        end = time.strftime("%Y-%m-%d", time.gmtime(flow["last_seen"]))
        lines.append(f"🕒 sampled flow: {start} → {end} ({flow['txs']} tx)")
    if flow and (flow["sent_to"] or flow["received_from"]):
        lines.append("\n🔁 <b>Top counterparties</b> (one hop, not ownership):")
        for addr, sats, count in flow["received_from"]:
            lines.append(f"  📥 {to_btc(sats)} BTC from <code>{esc(addr)}</code> ({count} tx)")
        for addr, sats, count in flow["sent_to"]:
            lines.append(f"  📤 {to_btc(sats)} BTC to <code>{esc(addr)}</code> ({count} tx)")
    lines.append(f'\n<a href="https://www.blockchain.com/explorer/addresses/btc/{esc(token)}">block explorer</a>')
    await message.answer(clip("\n".join(lines)), disable_web_page_preview=True)


@router.message(Command("eth"))
async def cmd_eth(message: Message, command: CommandObject) -> None:
    token = _first_arg(command)
    if not web_intel.ETH_RE.match(token):
        await message.answer(ETH_USAGE)
        return

    rpc, etherscan, spot_prices = await asyncio.gather(
        web_intel.fetch_eth(token),
        web_intel.fetch_etherscan(token, config.ETHERSCAN_API_KEY),
        prices.fetch_prices(),
    )
    if rpc is None:
        await message.answer("❗ Public Ethereum RPC failed (network/rate limit). Try again shortly.")
        return

    balance = rpc["balance_wei"] / 1e18
    lines = [f"⟠ <b>Ethereum address</b> — <code>{esc(token)}</code>"]
    lines.append(f"💰 balance: <b>{balance:,.6f} ETH</b>")
    usd = prices.format_usd(balance, spot_prices.get("ethereum"))
    if usd:
        lines.append(f"💵 ≈ {usd} (ETH ${spot_prices['ethereum']:,.2f})")
    lines.append(f"✉️ outgoing transactions (nonce): <b>{rpc['nonce']:,}</b>")

    first, last = etherscan.get("first"), etherscan.get("last")
    if first:
        lines.append(f"🥇 first activity: {esc(_unix_to_date(first['time']))}")
    if last:
        lines.append(f"🏁 last activity: {esc(_unix_to_date(last['time']))}")
    if not first and not last and config.ETHERSCAN_API_KEY:
        lines.append("📜 no on-chain activity found")
    if not config.ETHERSCAN_API_KEY:
        lines.append(
            "\n📜 First/last activity needs <code>ETHERSCAN_API_KEY</code> — "
            'free key: <a href="https://etherscan.io/myapikey">etherscan.io/myapikey</a>'
        )

    lines.append(f'\n<a href="https://etherscan.io/address/{esc(token)}">block explorer</a>')
    await message.answer(clip("\n".join(lines)), disable_web_page_preview=True)


def _unix_to_date(ts) -> str:
    from datetime import datetime, timezone

    try:
        return datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime("%Y-%m-%d")
    except (TypeError, ValueError, OSError):
        return "?"


@router.message(Command("bin"))
async def cmd_bin(message: Message, command: CommandObject) -> None:
    token = _first_arg(command)
    if not web_intel.BIN_RE.match(token):
        await message.answer(BIN_USAGE)
        return

    info = await web_intel.fetch_bin(token)
    if info is None:
        await message.answer("❗ binlist lookup failed (rate limit — free tier is ~250/day).")
        return

    lines = [f"💳 <b>BIN intelligence</b> — <code>{esc(token)}</code>"]
    scheme = " · ".join(p for p in (info["scheme"], info["type"], info["brand"]) if p)
    if scheme:
        lines.append(f"🏷 {esc(scheme)}")
    if info["prepaid"]:
        lines.append("⚡ prepaid card")
    if info["country_name"]:
        lines.append(f"🌍 {esc(info['country_name'])} {info['country_flag'] or ''}")
    if info["bank"]:
        lines.append(f"🏦 {esc(info['bank'])}")
    lines.append("\n<i>Public BIN metadata (issuer/scheme) — no account details involved.</i>")
    await message.answer(clip("\n".join(lines)))


@router.message(Command("ddg"))
async def cmd_ddg(message: Message, command: CommandObject) -> None:
    query = (command.args or "").strip()
    if not query:
        await message.answer(DDG_USAGE)
        return

    info = await web_intel.fetch_ddg(query)
    if info is None:
        found = await knowledge.lookup(query)
        summary = found["summary"]
        if summary is None and not found["results"]:
            await message.answer(
                f"🔎 No instant answer or Wikipedia entry for <b>{esc(query)}</b> — "
                "try more specific words, or /investigate the target."
            )
            return

        lines = [
            f"🔎 <b>{esc(summary['title'] if summary else query)}</b> "
            "<i>(Wikipedia fallback)</i>"
        ]
        if summary:
            if summary.get("description"):
                lines.append(esc(summary["description"]))
            if summary.get("extract"):
                lines.append(esc(summary["extract"][:900]))
            if summary.get("url"):
                lines.append(f'\n🔗 <a href="{esc(summary["url"])}">source</a>')
        if found["handles"]:
            lines.append("\n<b>Verified profile links</b> (Wikidata):")
            for label, url in found["handles"].items():
                lines.append(f'  • {esc(label)}: <a href="{esc(url)}">{esc(url)}</a>')
        if summary is None:
            lines.append("\n<b>Top results</b>:")
            for item in found["results"][:5]:
                lines.append(f"  • {esc(item['title'])} — {esc(item['snippet'][:90])}")
        await message.answer(clip("\n".join(lines)), disable_web_page_preview=True)
        return

    lines = [f"🔎 <b>{esc(info['heading'] or query)}</b>"]
    if info["answer"]:
        lines.append(esc(str(info["answer"])[:600]))
    if info["abstract"]:
        lines.append(esc(info["abstract"][:900]))
    if info["url"]:
        lines.append(f'\n🔗 <a href="{esc(info["url"])}">source</a>')
    if info["related"]:
        lines.append("\n<b>Related</b>:")
        for r in info["related"]:
            lines.append(f'  • <a href="{esc(r["url"])}">{esc((r["text"] or r["url"])[:80])}</a>')
    await message.answer(clip("\n".join(lines)), disable_web_page_preview=True)


@router.message(Command("github"))
async def cmd_github(message: Message, command: CommandObject) -> None:
    handle = _first_arg(command).lstrip("@")
    if not handle or not all(c.isalnum() or c == "-" for c in handle):
        await message.answer(
            "🐙 <b>Usage</b>: /github &lt;username&gt; — public profile, repos and recent activity."
        )
        return

    user = await github_intel.fetch_user(handle)
    if user is None:
        await message.answer(
            f"🐙 No public GitHub account found for <b>{esc(handle)}</b> "
            "(or the API rate limit was hit)."
        )
        return

    repos, events = await asyncio.gather(
        github_intel.fetch_repos(handle), github_intel.fetch_events(handle)
    )
    lines = [f"🐙 <b>{esc(user['name'] or user['login'])}</b> (@{esc(user['login'])})"]
    if user["bio"]:
        lines.append(f"📝 {esc(user['bio'][:220])}")
    details = []
    if user["company"]:
        details.append(f"🏢 {esc(user['company'])}")
    if user["location"]:
        details.append(f"📍 {esc(user['location'])}")
    if details:
        lines.append(" · ".join(details))
    lines.append(
        f"👥 {user['followers']:,} followers · {user['following']:,} following · "
        f"{user['public_repos']:,} repos · {user['public_gists']:,} gists"
    )
    if user["created_at"]:
        lines.append(f"📅 joined {esc(user['created_at'][:10])}")
    if user["blog"]:
        lines.append(f"🔗 {esc(user['blog'])}")
    lines.append(f'🌐 <a href="{esc(user["url"])}">{esc(user["url"])}</a>')

    if repos:
        lines.append("\n📦 <b>Recently updated public repos</b>:")
        for repo in repos:
            language = f" · {esc(repo['language'])}" if repo["language"] else ""
            fork = " · fork" if repo["fork"] else ""
            lines.append(
                f'  • <a href="{esc(repo["url"])}">{esc(repo["full_name"])}</a> '
                f"· ⭐ {repo['stars']:,}{language}{fork}"
            )
            if repo["description"]:
                lines.append(f"    <i>{esc(repo['description'][:100])}</i>")
    if events:
        lines.append("\n🕒 <b>Recent public activity</b>:")
        for event in events[:3]:
            lines.append(
                f"  • {esc(event['action'])} <b>{esc(event['repo'])}</b> "
                f"({esc((event['created_at'] or '')[:10])})"
            )

    lines.append(
        f"\n💡 Cross-check the same handle on Telegram with <code>/lookup @{esc(handle)}</code>"
    )
    await message.answer(clip("\n".join(lines)), disable_web_page_preview=True)


@router.message(Command("dns"))
async def cmd_dns(message: Message, command: CommandObject) -> None:
    domain = web_intel.extract_domain(_first_arg(command))
    if domain is None:
        await message.answer(
            "🧭 <b>Usage</b>: /dns &lt;domain&gt; — A, AAAA, MX, NS, TXT and CNAME records."
        )
        return

    records = await dns_intel.fetch_domain_records(domain)
    lines = [f"🧭 <b>DNS records</b> — <b>{esc(domain)}</b>"]
    for record_type in dns_intel.RECORD_TYPES:
        values = records.get(record_type) or []
        if not values:
            continue
        shown = ", ".join(esc(v[:120]) for v in values[:8])
        more = f" (+{len(values) - 8} more)" if len(values) > 8 else ""
        lines.append(f"  • <b>{record_type}</b>: {shown}{more}")
    if len(lines) == 1:
        lines.append("  No records returned (NXDOMAIN, no data, or a DoH provider failure).")
    lines.append("\n<i>Use /domain for history/reputation and /email for SPF/DMARC.</i>")
    await message.answer(clip("\n".join(lines)), disable_web_page_preview=True)
