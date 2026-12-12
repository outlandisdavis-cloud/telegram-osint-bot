"""Public t.me profile previews — works with NO account, zero ban risk.

Telegram renders a public HTML preview page for every public @username:
display name, bio/description, member counts, profile photo URL. This module
fetches and parses it with a light in-memory cache. Shallow data, but it makes
/lookup work before (or instead of) connecting a user account.
"""
from __future__ import annotations

import html as html_mod
import logging
import re
import time
import urllib.parse

import aiohttp

from services import httpc

LOG = logging.getLogger("web_preview")

_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
)
_TTL = 300.0  # seconds
_cache: dict[str, tuple[float, dict]] = {}

_TITLE = re.compile(r'<div class="tgme_page_title[^"]*"[^>]*>(.*?)</div>', re.S)
_DESC = re.compile(r'<div class="tgme_page_description[^"]*"[^>]*>(.*?)</div>', re.S)
_EXTRA = re.compile(r'<div class="tgme_page_extra[^"]*"[^>]*>(.*?)</div>', re.S)
_OG_IMAGE = re.compile(r'property="og:image" content="([^"]+)"')


def _clean(fragment: str) -> str:
    text = re.sub(r"<[^>]+>", "", fragment)
    text = html_mod.unescape(text)
    return re.sub(r"\s+", " ", text).strip()


def parse_tme(html: str) -> dict | None:
    """Extract the preview card from a t.me page. None = no public preview."""
    m = _TITLE.search(html)
    if m is None:
        return None

    kind = "user"
    if "tgme_page_channel" in html:
        kind = "channel"
    elif "tgme_page_group" in html:
        kind = "group"
    elif "tgme_page_bot" in html:
        kind = "bot"

    d = _DESC.search(html)
    e = _EXTRA.search(html)
    img = _OG_IMAGE.search(html)

    return {
        "title": _clean(m.group(1)),
        "kind": kind,
        "description": _clean(d.group(1)) if d else None,
        "extra": _clean(e.group(1)) if e else None,  # "X subscribers/members"
        "image": img.group(1) if img else None,
    }


async def fetch_preview(username: str) -> dict | None:
    """Fetch the public t.me preview for a username. None if hidden/missing."""
    username = username.strip().lstrip("@").rstrip("/")
    if not username:
        return None

    now = time.monotonic()
    cached = _cache.get(username)
    if cached is not None and now - cached[0] < _TTL:
        return cached[1]

    url = f"https://t.me/{urllib.parse.quote(username)}"
    try:
        timeout = aiohttp.ClientTimeout(total=15)
        async with httpc.client(
            headers={"User-Agent": _UA}, timeout=timeout
        ) as session:
            async with session.get(url) as resp:
                if resp.status != 200:
                    return None
                body = await resp.text()
    except Exception as e:  # network errors are expected sometimes
        LOG.debug("t.me fetch for %s failed: %s", username, e)
        return None

    parsed = parse_tme(body)
    if parsed is not None:
        _cache[username] = (now, parsed)
    return parsed
