"""Username permutation sweep: find a person's other handles on Telegram.

People register near-variants of their handle (`john.doe`, `johndoe_`,
`thejohndoe`). Generating a small, deterministic set of variants and checking
each against the public t.me preview is cheap (no account) and often turns up
an account the target never mentioned.

Preview fetches are cached by services.web_preview, so repeat runs are free.
"""
from __future__ import annotations

import asyncio
import re

from services import web_preview

BASE_RE = re.compile(r"[^A-Za-z0-9_]")


def base_of(username: str) -> str:
    return BASE_RE.sub("", (username or "").strip().lstrip("@").lower())[:26]


def variants(username: str, limit: int = 12) -> list[str]:
    """Deterministic handle variants, original excluded, Telegram-valid only."""
    base = base_of(username)
    if not base:
        return []
    compact = base.replace("_", "")
    candidates = [
        base.replace("_", "."),
        base.replace(".", "_"),
        compact,
        f"{base}_",
        f"_{base}",
        f"{compact}1",
        f"{compact}7",
        f"{compact}99",
        f"the{compact}",
        f"{compact}real",
        f"{compact}official",
        f"{compact}_bot",
        f"{compact}2",
        f"real{compact}",
    ]
    out: list[str] = []
    for cand in candidates:
        cand = cand.strip("._")
        if (
            cand
            and cand != base
            and cand not in out
            and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{3,31}", cand)
        ):
            out.append(cand)
        if len(out) >= limit:
            break
    return out


async def check_variants(username: str, limit: int = 12) -> list[dict]:
    """Existing Telegram previews for each variant (parallel, modest concurrency)."""
    candidates = variants(username, limit)
    semaphore = asyncio.Semaphore(4)

    async def probe(handle: str) -> dict | None:
        async with semaphore:
            preview = await web_preview.fetch_preview(handle)
        if preview is None:
            return None
        return {
            "handle": handle,
            "title": preview["title"],
            "kind": preview["kind"],
            "description": preview["description"],
        }

    results = await asyncio.gather(*(probe(h) for h in candidates))
    return [r for r in results if r is not None]
