"""Web & network intelligence from the free OSINT API catalog (gostrafx gist).

Keyless providers — verified live from this machine, no signup:
  ipwho.is                GeoIP + ASN for any IP
  internetdb.shodan.io    open ports, hostnames, CVEs, tags for an IP
  rdap.org                domain registration: registrar, created/expiry, NS
  dns.google (DoH)        MX records → mail provider / does it accept mail
  web.archive.org CDX     Wayback Machine first/latest snapshots
  urlscan.io              public scan counts + latest scan for a domain
  blockchain.info         Bitcoin address balance / tx counts
  mempool.space           Bitcoin fallback when blockchain.info rate-limits
  public Ethereum RPC     balance + outgoing tx count (publicnode.com)
  lookup.binlist.net      payment-card BIN metadata (Accept-Version: 3)
  api.duckduckgo.com      instant answers

Optional-key enrichments (.env):
  ABUSEIPDB_API_KEY       IP reputation (abuseipdb.com, free key)
  SHODAN_API_KEY          full host records: OS, banners, last scan (shodan.io)
  VIRUSTOTAL_API_KEY      domain reputation (virustotal.com, free key)
  ETHERSCAN_API_KEY       ETH first/last on-chain activity (etherscan.io)

Deliberately skipped (see README): dead or key-walled services, and paid
privacy-invasive ones (reverse phone books, face search).
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import socket
import urllib.parse

import aiohttp

from services import httpc
from services.cache import ttl
from services.outcome import Outcome

LOG = logging.getLogger("web_intel")

_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
)

BTC_RE = re.compile(r"^(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{15,90})$")
ETH_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
BIN_RE = re.compile(r"^\d{6,8}$")
DOMAIN_RE = re.compile(
    r"^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$"
)
ETH_RPC = "https://ethereum-rpc.publicnode.com"


# --- input helpers ------------------------------------------------------------------


def is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text.strip())
        return True
    except ValueError:
        return False


def extract_domain(text: str) -> str | None:
    """Pull a bare hostname out of a token (URLs tolerated)."""
    text = (text or "").strip()
    if not text:
        return None
    if "://" in text:
        text = urllib.parse.urlsplit(text).netloc
    elif "/" in text:
        text = text.split("/", 1)[0]
    text = text.split(":", 1)[0].split("@", 1)[-1].strip(".").lower()
    if not DOMAIN_RE.match(text):
        return None
    return text


def fmt_cdx_ts(ts: str) -> str:
    if not ts or len(ts) < 8:
        return ts or "?"
    return f"{ts[0:4]}-{ts[4:6]}-{ts[6:8]}" + (f" {ts[8:10]}:{ts[10:12]}" if len(ts) >= 12 else "")


async def resolve_domain(domain: str) -> str | None:
    """DNS resolve off the event loop. Returns the first address or None."""
    loop = asyncio.get_running_loop()

    def _lookup() -> str | None:
        try:
            infos = socket.getaddrinfo(domain, None)
            return infos[0][4][0] if infos else None
        except OSError:
            return None

    return await loop.run_in_executor(None, _lookup)


async def _get_json(url: str, headers: dict | None = None, timeout: float = 15.0):
    """Shared fetch: per-host throttling, retries and health live in httpc."""
    return await httpc.fetch_json(
        url,
        headers={"User-Agent": _UA, **(headers or {})},
        timeout=timeout,
    )


# --- GeoIP (ipwho.is) ----------------------------------------------------------------


def parse_ipwho(d: dict | None) -> dict | None:
    if not isinstance(d, dict) or not d.get("success"):
        return None
    conn = d.get("connection") or {}
    flag = d.get("flag") or {}
    tz = d.get("timezone") or {}
    return {
        "ip": d.get("ip"),
        "type": d.get("type"),
        "country": d.get("country"),
        "flag": flag.get("emoji"),
        "region": d.get("region"),
        "city": d.get("city"),
        "postal": d.get("postal"),
        "lat": d.get("latitude"),
        "lon": d.get("longitude"),
        "asn": conn.get("asn"),
        "org": conn.get("org"),
        "isp": conn.get("isp"),
        "timezone": tz.get("id"),
    }


@ttl(3600)
async def fetch_ipwho(ip: str) -> dict | None:
    return parse_ipwho(await _get_json(f"https://ipwho.is/{urllib.parse.quote(ip)}"))


# --- Shodan InternetDB (keyless exposure data) --------------------------------------------


def parse_internetdb(d: dict | None) -> dict | None:
    """Normalize internetdb.shodan.io JSON; None when Shodan knows nothing."""
    if not isinstance(d, dict) or not d.get("ip") or d.get("detail"):
        return None
    return {
        "ports": sorted({int(p) for p in d.get("ports") or [] if isinstance(p, int)}),
        "hostnames": [h for h in d.get("hostnames") or [] if isinstance(h, str)][:8],
        "tags": [t for t in d.get("tags") or [] if isinstance(t, str)][:8],
        "cpes": [c for c in d.get("cpes") or [] if isinstance(c, str)][:6],
        "vulns": sorted(v for v in d.get("vulns") or [] if isinstance(v, str)),
    }


@ttl(3600)
async def fetch_internetdb(ip: str) -> dict | None:
    """What the internet can see of an IP: open ports, hostnames, known CVEs."""
    return parse_internetdb(
        await _get_json(f"https://internetdb.shodan.io/{urllib.parse.quote(ip)}")
    )


# --- Shodan full host record (optional key) ----------------------------------------------


def parse_shodan_host(d: dict | None) -> dict | None:
    """Normalize api.shodan.io/shodan/host JSON into the InternetDB shape plus
    org/os/last_update. None when Shodan has no record (or an error came back)."""
    if not isinstance(d, dict) or d.get("error") or not d.get("ip_str"):
        return None
    cpes: list[str] = []
    for banner in d.get("data") or []:
        if isinstance(banner, dict):
            for cpe in banner.get("cpe") or []:
                if isinstance(cpe, str) and cpe not in cpes:
                    cpes.append(cpe)
    vulns = d.get("vulns") or []
    if isinstance(vulns, dict):  # some plans return {CVE: {details}}
        vulns = list(vulns)
    return {
        "ports": sorted({int(p) for p in d.get("ports") or [] if isinstance(p, int)}),
        "hostnames": [h for h in d.get("hostnames") or [] if isinstance(h, str)][:8],
        "tags": [t for t in d.get("tags") or [] if isinstance(t, str)][:8],
        "cpes": cpes[:6],
        "vulns": sorted(v for v in vulns if isinstance(v, str)),
        "org": d.get("org"),
        "os": d.get("os"),
        "last_update": (d.get("last_update") or "")[:10] or None,
    }


async def fetch_shodan_host(ip: str, api_key: str) -> dict | None:
    """Full Shodan host record (needs SHODAN_API_KEY). None = no key/no data.
    Supersedes InternetDB when present: same exposure data plus OS and banners."""
    if not api_key:
        return None
    url = (
        f"https://api.shodan.io/shodan/host/{urllib.parse.quote(ip)}"
        f"?key={urllib.parse.quote(api_key)}"
    )
    try:
        async with httpc.client(timeout=aiohttp.ClientTimeout(total=20)) as session:
            async with session.get(url) as resp:
                if resp.status != 200:
                    return None
                return parse_shodan_host(await resp.json(content_type=None))
    except Exception as e:
        LOG.debug("shodan host failed: %s", e)
        return None


# --- IP reputation (AbuseIPDB, optional key) --------------------------------------------


def parse_abuseipdb(d: dict | None) -> dict | None:
    data = (d or {}).get("data")
    if not isinstance(data, dict):
        return None
    return {
        "score": data.get("abuseConfidenceScore"),
        "reports": data.get("totalReports"),
        "isp": data.get("isp"),
        "usage": data.get("usageType"),
        "is_tor": data.get("isTor"),
    }


async def check_abuseipdb(ip: str, api_key: str) -> Outcome:
    if not api_key:
        return Outcome(None, "skipped", "no key")
    url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={urllib.parse.quote(ip)}&maxAgeInDays=90"
    try:
        async with httpc.client(
            headers={"Key": api_key, "Accept": "application/json"},
            timeout=aiohttp.ClientTimeout(total=15),
        ) as session:
            async with session.get(url) as resp:
                if resp.status != 200:
                    return Outcome(None, "failed", f"HTTP {resp.status}")
                parsed = parse_abuseipdb(await resp.json(content_type=None))
                if parsed is None:
                    return Outcome(None, "failed", "unreadable response")
                return Outcome(parsed, "answered")
    except Exception as e:
        LOG.debug("abuseipdb failed: %s", e)
        return Outcome(None, "failed", str(e)[:80] or "network error")


async def fetch_abuseipdb(ip: str, api_key: str) -> dict | None:
    outcome = await check_abuseipdb(ip, api_key)
    return outcome.data if outcome.answered else None


# --- Wayback Machine (archive.org CDX, keyless) ------------------------------------------


def parse_cdx(rows) -> str | None:
    """CDX json is [[header], [ts, ...], ...] — return the first data timestamp."""
    if not isinstance(rows, list) or len(rows) < 2:
        return None
    row = rows[1]
    return row[0] if isinstance(row, list) and row else None


@ttl(3600)
async def fetch_wayback(target: str) -> dict | None:
    """First & latest Wayback snapshots for a domain/URL (None if never archived)."""
    base = f"https://web.archive.org/cdx/search/cdx?url={urllib.parse.quote(target)}&fl=timestamp&output=json"
    first = parse_cdx(await _get_json(f"{base}&limit=1", timeout=20))
    last = parse_cdx(await _get_json(f"{base}&limit=-1&fastLatest=true", timeout=20))
    if first is None and last is None:
        return None
    return {
        "first": first,
        "last": last,
        "first_url": f"https://web.archive.org/web/{first}/" if first else None,
        "last_url": f"https://web.archive.org/web/{last}/" if last else None,
    }


# --- urlscan.io (keyless search) -----------------------------------------------------------


def parse_urlscan(d: dict | None) -> dict | None:
    if not isinstance(d, dict) or "total" not in d:
        return None
    results = d.get("results") or []
    latest = results[0] if results else {}
    task = latest.get("task") or {}
    page = latest.get("page") or {}
    return {
        "total": d.get("total", 0),
        "latest_time": task.get("time"),
        "latest_page": page.get("url"),
    }


@ttl(900)
async def fetch_urlscan(domain: str) -> dict | None:
    url = f"https://urlscan.io/api/v1/search/?q=domain:{urllib.parse.quote(domain)}&size=1"
    return parse_urlscan(await _get_json(url))


# --- RDAP (keyless registration data, the modern whois) -----------------------------------


def _rdap_date(d: dict, action: str) -> str | None:
    for event in d.get("events") or []:
        if isinstance(event, dict) and (event.get("eventAction") or "").lower() == action:
            value = (event.get("eventDate") or "")[:10]
            return value or None
    return None


def _rdap_registrar(d: dict) -> str | None:
    """Registrar name out of the vCard of the entity with the 'registrar' role."""
    for entity in d.get("entities") or []:
        if not isinstance(entity, dict) or "registrar" not in (entity.get("roles") or []):
            continue
        vcard = entity.get("vcardArray") or [None, []]
        fields = vcard[1] if len(vcard) > 1 else []
        for field in fields:
            if isinstance(field, list) and len(field) > 3 and field[0] == "fn":
                return str(field[3])
    return None


def parse_rdap(d: dict | None) -> dict | None:
    if not isinstance(d, dict) or not d.get("ldhName"):
        return None
    nameservers = [
        ns["ldhName"]
        for ns in d.get("nameservers") or []
        if isinstance(ns, dict) and ns.get("ldhName")
    ]
    return {
        "domain": str(d["ldhName"]).lower(),
        "registrar": _rdap_registrar(d),
        "created": _rdap_date(d, "registration"),
        "updated": _rdap_date(d, "last changed"),
        "expires": _rdap_date(d, "expiration"),
        "status": [s for s in d.get("status") or [] if isinstance(s, str)][:4],
        "nameservers": nameservers[:8],
    }


@ttl(3600)
async def fetch_rdap(domain: str) -> dict | None:
    """Registrar, creation/expiry dates and nameservers (rdap.org redirects to
    the registry). None = no registration record for this name."""
    return parse_rdap(
        await _get_json(f"https://rdap.org/domain/{urllib.parse.quote(domain)}", timeout=20)
    )


# --- DNS over HTTPS (Google, keyless): MX / mail hosting -------------------------------------

DNS_DOH = "https://dns.google/resolve"


def parse_dns_mx(d: dict | None) -> list[tuple[int, str]] | None:
    """MX records as sorted (priority, host). None = query failed; [] = no mail."""
    if not isinstance(d, dict):
        return None
    records: list[tuple[int, str]] = []
    for answer in d.get("Answer") or []:
        if not isinstance(answer, dict) or answer.get("type") != 15:
            continue
        parts = (answer.get("data") or "").split()
        if len(parts) == 2 and parts[0].isdigit():
            records.append((int(parts[0]), parts[1].rstrip(".").lower()))
    return sorted(records)


# (needle in MX host, human label) — checked in order.
_MAIL_PROVIDERS: tuple[tuple[str, str], ...] = (
    ("google", "Google Workspace / Gmail"),
    ("outlook", "Microsoft 365 / Outlook"),
    ("protonmail", "Proton Mail"),
    ("zoho", "Zoho Mail"),
    ("yandex", "Yandex Mail"),
    ("mail.ru", "Mail.ru"),
    ("icloud", "iCloud Mail"),
    ("qq.com", "QQ Mail"),
    ("163.com", "NetEase Mail"),
    ("mimecast", "Mimecast email gateway"),
    ("pphosted", "Proofpoint email gateway"),
    ("barracuda", "Barracuda email gateway"),
)


def mail_provider(mx: list[tuple[int, str]] | None) -> str | None:
    """Name the mail host behind a domain's MX records, when recognizable."""
    hosts = " ".join(host for _priority, host in mx or [])
    for needle, label in _MAIL_PROVIDERS:
        if needle in hosts:
            return label
    return None


@ttl(3600)
async def fetch_dns_mx(domain: str) -> list[tuple[int, str]] | None:
    """MX of a domain: tells you whether it takes mail and who hosts it."""
    return parse_dns_mx(
        await _get_json(f"{DNS_DOH}?name={urllib.parse.quote(domain)}&type=MX", timeout=12)
    )


# --- Mail authentication: SPF / DMARC via the same DoH endpoint ----------------------------


def parse_dns_txt(d: dict | None) -> list[str] | None:
    """TXT records, with dns.google's multi-chunk quoting collapsed."""
    if not isinstance(d, dict):
        return None
    records: list[str] = []
    for answer in d.get("Answer") or []:
        if isinstance(answer, dict) and answer.get("type") == 16:
            raw = (answer.get("data") or "").strip()
            records.append(raw.replace('" "', "").strip('"'))
    return records


def _tag_value(record: str, tag: str) -> str | None:
    for part in record.split(";"):
        key, _, value = part.strip().partition("=")
        if key.strip().lower() == tag:
            return value.strip()
    return None


def summarise_mail_auth(
    spf_records: list[str] | None, dmarc_records: list[str] | None
) -> dict:
    """Reduce TXT records to the two facts that matter: SPF present and DMARC policy."""
    spf = next((r for r in spf_records or [] if r.lower().startswith("v=spf1")), None)
    dmarc = next((r for r in dmarc_records or [] if r.lower().startswith("v=dmarc1")), None)
    all_qualifier = None
    if spf:
        all_qualifier = next(
            (tok for tok in reversed(spf.split()) if tok.lower().endswith("all")), None
        )
    policy = None
    if dmarc:
        policy = _tag_value(dmarc, "p") or _tag_value(dmarc, "sp")
    return {
        "spf": spf,
        "spf_all": all_qualifier.lower() if all_qualifier else None,
        "dmarc": dmarc,
        "dmarc_policy": (policy or "").lower() or None,
    }


@ttl(3600)
async def fetch_mail_auth(domain: str) -> dict | None:
    """SPF + DMARC for a domain: whether its mail can be spoofed convincingly."""
    name = urllib.parse.quote(domain)
    dmarc_name = urllib.parse.quote(f"_dmarc.{domain}")
    spf, dmarc = await asyncio.gather(
        _get_json(f"{DNS_DOH}?name={name}&type=TXT", timeout=12),
        _get_json(f"{DNS_DOH}?name={dmarc_name}&type=TXT", timeout=12),
    )
    if spf is None and dmarc is None:
        return None
    return summarise_mail_auth(parse_dns_txt(spf), parse_dns_txt(dmarc))


# --- VirusTotal (optional key) ---------------------------------------------------------------


def parse_virustotal(d: dict | None) -> dict | None:
    if not isinstance(d, dict):
        return None
    data = d.get("data") or {}
    attrs = data.get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    if not stats:
        return None
    return {
        "reputation": attrs.get("reputation"),
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
    }


async def check_virustotal(domain: str, api_key: str) -> Outcome:
    if not api_key:
        return Outcome(None, "skipped", "no key")
    url = f"https://www.virustotal.com/api/v3/domains/{urllib.parse.quote(domain)}"
    try:
        async with httpc.client(
            headers={"x-apikey": api_key},
            timeout=aiohttp.ClientTimeout(total=20),
        ) as session:
            async with session.get(url) as resp:
                if resp.status != 200:
                    return Outcome(None, "failed", f"HTTP {resp.status}")
                parsed = parse_virustotal(await resp.json(content_type=None))
                if parsed is None:
                    return Outcome(None, "failed", "unreadable response")
                return Outcome(parsed, "answered")
    except Exception as e:
        LOG.debug("virustotal failed: %s", e)
        return Outcome(None, "failed", str(e)[:80] or "network error")


async def fetch_virustotal(domain: str, api_key: str) -> dict | None:
    outcome = await check_virustotal(domain, api_key)
    return outcome.data if outcome.answered else None


# --- Bitcoin (blockchain.info, keyless) --------------------------------------------------------


def parse_btcinfo(d: dict | None) -> dict | None:
    if not isinstance(d, dict) or "address" not in d:
        return None
    return {
        "address": d.get("address"),
        "n_tx": d.get("n_tx"),
        "total_received": d.get("total_received"),
        "total_sent": d.get("total_sent"),
        "final_balance": d.get("final_balance"),
    }


def parse_mempool(d: dict | None) -> dict | None:
    """mempool.space address JSON → the same shape as parse_btcinfo."""
    if not isinstance(d, dict):
        return None
    chain = d.get("chain_stats") or {}
    if "tx_count" not in chain:
        return None
    funded = int(chain.get("funded_txo_sum") or 0)
    spent = int(chain.get("spent_txo_sum") or 0)
    return {
        "address": d.get("address"),
        "n_tx": int(chain.get("tx_count") or 0),
        "total_received": funded,
        "total_sent": spent,
        "final_balance": funded - spent,
    }


@ttl(600)
async def fetch_btc(address: str) -> dict | None:
    """blockchain.info first, mempool.space as the keyless fallback."""
    info = parse_btcinfo(
        await _get_json(
            f"https://blockchain.info/rawaddr/{urllib.parse.quote(address)}?limit=1", timeout=20
        )
    )
    if info is not None:
        return info
    return parse_mempool(
        await _get_json(f"https://mempool.space/api/address/{urllib.parse.quote(address)}", timeout=15)
    )


def parse_btc_txs(txs, address: str) -> dict | None:
    """Counterparties and activity window from mempool.space transaction JSON.

    Only one hop: who funded this address and where its own spends went. Every
    entry is (address, sats, tx count), biggest first, capped at five. This is
    the standard first pivot in a chain analysis and is deliberately labelled
    as recent flow, not as ownership.
    """
    if not isinstance(txs, list):
        return None
    me = address.lower()
    senders: dict[str, list[int]] = {}
    recipients: dict[str, list[int]] = {}
    times: list[int] = []
    for tx in txs:
        if not isinstance(tx, dict):
            continue
        block_time = (tx.get("status") or {}).get("block_time")
        if block_time:
            times.append(int(block_time))
        vin = tx.get("vin") or []
        spends_mine = any(
            ((v or {}).get("prevout") or {}).get("scriptpubkey_address", "").lower() == me
            for v in vin
        )
        if spends_mine:
            for vout in tx.get("vout") or []:
                vout = vout or {}
                dst = (vout.get("scriptpubkey_address") or "").lower()
                if not dst or dst == me:
                    continue
                slot = recipients.setdefault(dst, [0, 0])
                slot[0] += int(vout.get("value") or 0)
                slot[1] += 1
        else:
            for v in vin:
                prev = (v or {}).get("prevout") or {}
                src = (prev.get("scriptpubkey_address") or "").lower()
                if not src or src == me:
                    continue
                slot = senders.setdefault(src, [0, 0])
                slot[0] += int(prev.get("value") or 0)
                slot[1] += 1

    def top(entries: dict[str, list[int]]) -> list[tuple[str, int, int]]:
        ranked = sorted(((a, v[0], v[1]) for a, v in entries.items()), key=lambda r: r[1], reverse=True)
        return ranked[:5]

    return {
        "received_from": top(senders),
        "sent_to": top(recipients),
        "first_seen": min(times) if times else None,
        "last_seen": max(times) if times else None,
        "txs": len(txs),
    }


@ttl(900)
async def fetch_btc_counterparties(address: str) -> dict | None:
    """One-hop counterparties for an address (mempool.space, keyless)."""
    return parse_btc_txs(
        await _get_json(
            f"https://mempool.space/api/address/{urllib.parse.quote(address)}/txs", timeout=20
        ),
        address,
    )


# --- Ethereum (public RPC keyless + optional Etherscan) ---------------------------------------


def parse_eth_rpc(results: list) -> dict | None:
    """Batched RPC responses: balance (id=1) and transaction count (id=2)."""
    if not isinstance(results, list) or len(results) < 2:
        return None
    by_id = {}
    for r in results:
        if isinstance(r, dict) and "result" in r:
            by_id[r.get("id")] = int(r["result"], 16)
    if 1 not in by_id or 2 not in by_id:
        return None
    return {"balance_wei": by_id[1], "nonce": by_id[2]}


async def fetch_eth(address: str) -> dict | None:
    payload = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_getBalance",
            "params": [address, "latest"],
        },
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "eth_getTransactionCount",
            "params": [address, "latest"],
        },
    ]
    try:
        async with httpc.client(
            timeout=aiohttp.ClientTimeout(total=15)
        ) as session:
            async with session.post(ETH_RPC, json=payload) as resp:
                if resp.status != 200:
                    return None
                return parse_eth_rpc(await resp.json(content_type=None))
    except Exception as e:
        LOG.debug("eth rpc failed: %s", e)
        return None


def parse_etherscan_txlist(d: dict | None) -> dict | None:
    if not isinstance(d, dict):
        return None
    result = d.get("result")
    if isinstance(result, list) and result and isinstance(result[0], dict):
        tx = result[0]
        return {
            "hash": tx.get("hash"),
            "time": tx.get("timeStamp"),
            "value_wei": tx.get("value"),
        }
    return None


async def fetch_etherscan(address: str, api_key: str) -> dict:
    """First & last outgoing tx via Etherscan. Empty dict if no key or no data."""
    if not api_key:
        return {}
    base = (
        "https://api.etherscan.io/v2/api?chainid=1&module=account&action=txlist"
        f"&address={urllib.parse.quote(address)}&page=1&offset=1&apikey={api_key}"
    )
    first = parse_etherscan_txlist(await _get_json(f"{base}&sort=asc"))
    last = parse_etherscan_txlist(await _get_json(f"{base}&sort=desc"))
    return {"first": first, "last": last}


# --- BIN (binlist.net, keyless) -------------------------------------------------------------------


def parse_binlist(d: dict | None) -> dict | None:
    if not isinstance(d, dict) or "scheme" not in d:
        return None
    country = d.get("country") or {}
    bank = d.get("bank") or {}
    return {
        "scheme": d.get("scheme"),
        "type": d.get("type"),
        "brand": d.get("brand"),
        "prepaid": d.get("prepaid"),
        "country_name": country.get("name"),
        "country_flag": country.get("emoji"),
        "bank": bank.get("name"),
    }


@ttl(86400)
async def fetch_bin(bin_number: str) -> dict | None:
    url = f"https://lookup.binlist.net/{urllib.parse.quote(bin_number)}"
    return parse_binlist(await _get_json(url, headers={"Accept-Version": "3"}))


# --- DuckDuckGo instant answers (keyless) ------------------------------------------------------------


def parse_ddg(d: dict | None) -> dict | None:
    if not isinstance(d, dict) or not (d.get("AbstractText") or d.get("Abstract") or d.get("Answer")):
        return None
    related = []
    for t in (d.get("RelatedTopics") or [])[:6]:
        if isinstance(t, dict) and t.get("FirstURL"):
            related.append({"text": t.get("Text"), "url": t.get("FirstURL")})
        if len(related) >= 3:
            break
    return {
        "heading": d.get("Heading"),
        "abstract": d.get("AbstractText") or d.get("Abstract"),
        "url": d.get("AbstractURL"),
        "answer": d.get("Answer"),
        "related": related,
    }


@ttl(3600)
async def fetch_ddg(query: str) -> dict | None:
    url = (
        "https://api.duckduckgo.com/?q="
        + urllib.parse.quote_plus(query)
        + "&format=json&no_html=1&skip_disambig=1"
    )
    return parse_ddg(await _get_json(url))
