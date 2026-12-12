"""General DNS records via the same keyless dns.google DoH endpoint used by
web_intel. Kept separate so /dns can expose all common record types without
duplicating the MX/SPF/DMARC-specific helpers."""
from __future__ import annotations

import asyncio
import urllib.parse

from services import httpc
from services.cache import ttl
from services.web_intel import DNS_DOH

RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME")


def parse_records(data: dict | None) -> list[str]:
    """Extract non-empty answer data from a DoH JSON response."""
    if not isinstance(data, dict):
        return []
    return [
        str(answer["data"])
        for answer in data.get("Answer") or []
        if isinstance(answer, dict) and answer.get("data")
    ]


async def fetch_record(domain: str, record_type: str) -> list[str]:
    name = urllib.parse.quote(domain)
    rtype = urllib.parse.quote(record_type)
    try:
        async with httpc.client(timeout=12) as session:
            async with session.get(f"{DNS_DOH}?name={name}&type={rtype}") as resp:
                if resp.status != 200:
                    return []
                return parse_records(await resp.json(content_type=None))
    except Exception:
        return []


@ttl(1800)
async def fetch_domain_records(domain: str) -> dict[str, list[str]]:
    """Return {"A": [...], "AAAA": [...], "MX": [...], "NS": [...],
    "TXT": [...], "CNAME": [...]} with empty lists for missing records."""
    records = await asyncio.gather(
        *(fetch_record(domain, record_type) for record_type in RECORD_TYPES)
    )
    return dict(zip(RECORD_TYPES, records))
