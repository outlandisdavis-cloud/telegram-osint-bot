"""Disposable and free webmail provider detection.

The blocklist is the actively maintained public list at
https://github.com/disposable-email-domains/disposable-email-domains.
It is cached in memory for a day, with a small offline fallback so the feature
still works if GitHub is unreachable on first use.
"""
from __future__ import annotations

import time

from services import httpc

BLOCKLIST_URL = (
    "https://raw.githubusercontent.com/disposable-email-domains/"
    "disposable-email-domains/master/disposable_email_blocklist.conf"
)

FREE_PROVIDERS = frozenset(
    {
        "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.uk", "ymail.com",
        "outlook.com", "hotmail.com", "hotmail.co.uk", "live.com", "msn.com",
        "icloud.com", "me.com", "mac.com", "aol.com", "proton.me",
        "protonmail.com", "zoho.com", "mail.com", "gmx.com", "gmx.net",
        "yandex.com", "yandex.ru", "mail.ru", "inbox.ru", "list.ru", "bk.ru",
        "tutanota.com", "tuta.io", "fastmail.com", "hushmail.com",
    }
)

# Only used if the remote blocklist has never been fetched successfully.
_FALLBACK_DISPOSABLE = frozenset(
    {
        "mailinator.com", "tempmail.com", "temp-mail.org", "guerrillamail.com",
        "guerrillamail.net", "guerrillamail.org", "10minutemail.com",
        "10minutemail.net", "maildrop.cc", "throwawaymail.com", "yopmail.com",
        "getnada.com", "sharklasers.com", "mailnesia.com", "dispostable.com",
        "trashmail.com", "trashmail.net", "trashmail.me", "mohmal.com",
        "emailfake.com", "fakeinbox.com", "tempinbox.com", "burnermail.io",
    }
)

_domains: set[str] | None = None
_loaded_at = 0.0
_TTL_SECONDS = 86400.0


def parse_blocklist(text: str) -> set[str]:
    return {
        line.strip().lower()
        for line in (text or "").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }


def is_free_provider(domain: str) -> bool:
    return (domain or "").strip().lower() in FREE_PROVIDERS


async def is_disposable(domain: str) -> bool:
    global _domains, _loaded_at
    domain = (domain or "").strip().lower()
    if not domain:
        return False

    now = time.monotonic()
    if _domains is None or now - _loaded_at > _TTL_SECONDS:
        try:
            async with httpc.client(timeout=20) as session:
                async with session.get(BLOCKLIST_URL) as resp:
                    if resp.status == 200:
                        parsed = parse_blocklist(await resp.text())
                        if parsed:
                            _domains = parsed
                            _loaded_at = now
        except Exception:
            # Keep an older cached list if we have one; otherwise use fallback.
            pass
        if _domains is None:
            _domains = set(_FALLBACK_DISPOSABLE)
            _loaded_at = now

    return domain in _domains
