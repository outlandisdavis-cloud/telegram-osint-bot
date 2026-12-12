"""Read public channel posts from the t.me web preview — no account, no risk.

`https://t.me/s/<handle>` serves the last ~20 posts of any PUBLIC channel as
plain HTML (no login, no MTProto). That is the zero-risk half of channel
coverage: channels where the bot is not an admin can still be read, searched
and watched.

Parsers are pure functions so they stay offline-testable; only fetch_* touches
the network.
"""
from __future__ import annotations

import asyncio
import html as html_mod
import logging
import re
import urllib.parse

from services import httpc

LOG = logging.getLogger("public_posts")

_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
)
HANDLE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{3,31}$")

_BLOCK = re.compile(r'data-post="([A-Za-z0-9_]+)/(\d+)"(.*?)(?=data-post="|\Z)', re.S)
_TEXT = re.compile(r'class="tgme_widget_message_text[^"]*"[^>]*>(.*?)</div>', re.S)
_TIME = re.compile(r'<time[^>]*datetime="([^"]+)"')
_TAGS = re.compile(r"<[^>]+>")


def _clean(fragment: str) -> str:
    text = re.sub(r"<br\s*/?>", "\n", fragment)
    text = _TAGS.sub("", text)
    text = html_mod.unescape(text)
    text = re.sub(r"[ \t]+", " ", text)
    return re.sub(r"\n{3,}", "\n\n", text).strip()


def parse_channel_posts(html: str, handle: str) -> list[dict]:
    """Extract posts from one t.me/s page, oldest first, de-duplicated."""
    posts: dict[int, dict] = {}
    for match in _BLOCK.finditer(html or ""):
        author, raw_id, body = match.group(1), match.group(2), match.group(3)
        try:
            post_id = int(raw_id)
        except ValueError:
            continue
        text_match = _TEXT.search(body)
        time_match = _TIME.search(body)
        text = _clean(text_match.group(1)) if text_match else ""
        ts = time_match.group(1) if time_match else ""
        if not text and not ts:
            continue  # service message / empty media-only card
        posts[post_id] = {
            "handle": (author or handle).lower(),
            "post_id": post_id,
            "ts": ts,
            "text": text,
            "url": f"https://t.me/{author or handle}/{post_id}",
        }
    return [posts[key] for key in sorted(posts)]


async def fetch_channel_page(handle: str, before: int | None = None) -> list[dict]:
    handle = handle.strip().lstrip("@").lower()
    if not HANDLE_RE.match(handle):
        return []
    url = f"https://t.me/s/{urllib.parse.quote(handle)}"
    if before:
        url += f"?before={int(before)}"
    body = await httpc.fetch_text(url, headers={"User-Agent": _UA}, timeout=20)
    if not body:
        return []
    return parse_channel_posts(body, handle)


async def fetch_channel_posts(handle: str, pages: int = 1) -> list[dict]:
    """Newest posts of a public channel, up to `pages` × ~20, oldest first."""
    handle = handle.strip().lstrip("@").lower()
    if not HANDLE_RE.match(handle):
        return []
    collected: dict[int, dict] = {}
    before: int | None = None
    for _ in range(max(1, min(pages, 10))):
        batch = await fetch_channel_page(handle, before)
        fresh = [p for p in batch if p["post_id"] not in collected]
        if not fresh:
            break
        for post in fresh:
            collected[post["post_id"]] = post
        before = min(p["post_id"] for p in fresh)
        await asyncio.sleep(1.0)  # be gentle with the preview endpoint
    return [collected[key] for key in sorted(collected)]
