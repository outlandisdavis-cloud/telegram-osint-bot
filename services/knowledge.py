"""Keyless entity resolution: Wikipedia summaries and Wikidata profile links.

DuckDuckGo instant answers are often empty; Wikipedia/Wikidata almost always
know a person or company and, crucially, Wikidata links official accounts:
an X handle here is a verified pivot to the person's other identifiers.

Only property IDs verified live against the Wikidata API are mapped.
"""
from __future__ import annotations

import html as html_mod
import logging
import re
import urllib.parse

import config
from services import httpc

LOG = logging.getLogger("knowledge")

WIKI_API = "https://en.wikipedia.org/w/api.php"
WIKI_SUMMARY = "https://en.wikipedia.org/api/rest_v1/page/summary/"
# Wikimedia 403s user agents without a contactable identifier — see config.
USER_AGENT = config.WIKI_USER_AGENT

_TAG_RE = re.compile(r"<[^>]+>")

# property id -> (label, url prefix). Verified 2026-12 against wikidata.org.
HANDLE_PROPS: tuple[tuple[str, str, str], ...] = (
    ("P856", "official site", ""),
    ("P2002", "X / Twitter", "https://x.com/"),
    ("P2013", "Facebook", "https://facebook.com/"),
    ("P2003", "Instagram", "https://instagram.com/"),
    ("P2397", "YouTube", "https://www.youtube.com/channel/"),
)


def _clean(text: str | None) -> str:
    return re.sub(r"\s+", " ", html_mod.unescape(_TAG_RE.sub("", text or ""))).strip()


def parse_search(data: dict | None) -> list[dict]:
    if not isinstance(data, dict):
        return []
    items = (data.get("query") or {}).get("search") or []
    return [
        {"title": i.get("title"), "snippet": _clean(i.get("snippet"))}
        for i in items
        if isinstance(i, dict) and i.get("title")
    ]


def parse_summary(data: dict | None) -> dict | None:
    if not isinstance(data, dict) or data.get("type") == "disambiguation":
        return None
    extract = data.get("extract")
    if not extract and not data.get("description"):
        return None
    urls = data.get("content_urls") or {}
    desktop = (urls.get("desktop") or {}).get("page")
    return {
        "title": data.get("title"),
        "description": data.get("description"),
        "extract": extract,
        "url": desktop,
        "wikibase": data.get("wikibase_item"),
    }


def _value(claim: dict):
    try:
        return claim["mainsnak"]["datavalue"]["value"]
    except (KeyError, TypeError):
        return None


def parse_handles(data: dict | None) -> dict[str, str]:
    """Map verified profile links (label -> URL/handle) from a Wikidata entity."""
    entities = (data or {}).get("entities") or {}
    out: dict[str, str] = {}
    for entity in entities.values():
        claims = (entity or {}).get("claims") or {}
        for prop, label, prefix in HANDLE_PROPS:
            for claim in claims.get(prop) or []:
                value = _value(claim)
                if isinstance(value, str) and value:
                    out[label] = value if prefix == "" else f"{prefix}{value}"
                    break
    return out


async def search(query: str, limit: int = 5) -> list[dict]:
    params = urllib.parse.urlencode(
        {
            "action": "query",
            "list": "search",
            "srsearch": query,
            "format": "json",
            "srlimit": max(1, min(limit, 10)),
            "srprop": "snippet",
        }
    )
    return parse_search(
        await httpc.fetch_json(
            f"{WIKI_API}?{params}", headers={"User-Agent": USER_AGENT}, timeout=15
        )
    )


async def summary(title: str) -> dict | None:
    slug = urllib.parse.quote((title or "").strip().replace(" ", "_"))
    if not slug:
        return None
    return parse_summary(
        await httpc.fetch_json(
            f"{WIKI_SUMMARY}{slug}", headers={"User-Agent": USER_AGENT}, timeout=15
        )
    )


async def handles(qid: str) -> dict[str, str]:
    if not qid:
        return {}
    params = urllib.parse.urlencode(
        {"action": "wbgetentities", "ids": qid, "props": "claims", "format": "json"}
    )
    return parse_handles(
        await httpc.fetch_json(
            f"https://www.wikidata.org/w/api.php?{params}",
            headers={"User-Agent": USER_AGENT},
            timeout=15,
        )
    )


async def lookup(query: str) -> dict:
    """Search + top-hit summary + verified profile links, each best-effort."""
    results = await search(query)
    if not results:
        return {"results": [], "summary": None, "handles": {}}
    summary_data = await summary(results[0]["title"])
    handle_map = await handles(summary_data["wikibase"]) if summary_data and summary_data.get("wikibase") else {}
    return {"results": results, "summary": summary_data, "handles": handle_map}
