"""Contact intelligence: phone metadata (offline) and email lookups.

Phone: libphonenumber — validity, country, region, carrier, line type and
timezones, computed locally with zero network calls, plus a Telegram
registration check via the MTProto layer (done by the handler).

Email: free public sources — Gravatar profiles, GitHub account search —
plus optional keyed enrichments: breach checks via Have I Been Pwned
(HIBP_API_KEY) and deliverability verification via Hunter.io (HUNTER_IO_KEY).

Phone also supports an optional live carrier/line-type cross-check via
Numverify (NUMVERIFY_API_KEY); the offline libphonenumber intel needs no key.

Fetchers are separated from parsers so the parsers stay offline-testable.
"""
from __future__ import annotations

import hashlib
import logging
import re
import urllib.parse

import aiohttp
import phonenumbers
from phonenumbers import carrier as ph_carrier
from phonenumbers import geocoder as ph_geocoder
from phonenumbers import timezone as ph_timezone

from services import httpc
from services.cache import ttl

LOG = logging.getLogger("contact_intel")

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")

_LINE_TYPES = {
    phonenumbers.PhoneNumberType.MOBILE: "mobile",
    phonenumbers.PhoneNumberType.FIXED_LINE: "fixed line",
    phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: "fixed line or mobile",
    phonenumbers.PhoneNumberType.VOIP: "VoIP",
    phonenumbers.PhoneNumberType.TOLL_FREE: "toll-free",
    phonenumbers.PhoneNumberType.PREMIUM_RATE: "premium rate",
    phonenumbers.PhoneNumberType.SHARED_COST: "shared cost",
}


def valid_email(address: str | None) -> bool:
    return bool(_EMAIL_RE.match((address or "").strip()))


# --- phone (offline) ---------------------------------------------------------------


def phone_intel(raw: str) -> dict:
    """Parse and enrich a phone number. Raises NumberParseException on garbage.

    All lookups are against the bundled libphonenumber metadata — no network.
    Carrier/line-type data is best-effort per region (US numbers are rich,
    some countries publish none).
    """
    parsed = phonenumbers.parse(raw, None)
    number_type = phonenumbers.number_type(parsed)
    return {
        "e164": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164),
        "international": phonenumbers.format_number(
            parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL
        ),
        "valid": phonenumbers.is_valid_number(parsed),
        "country": phonenumbers.region_code_for_number(parsed),
        "geolocation": ph_geocoder.description_for_number(parsed, "en") or None,
        "carrier": ph_carrier.name_for_number(parsed, "en") or None,
        "line_type": _LINE_TYPES.get(number_type, "unknown"),
        "timezones": list(ph_timezone.time_zones_for_number(parsed)),
    }


# --- email parsers (pure functions) ---------------------------------------------------


def parse_gravatar_v3(data: dict) -> dict | None:
    """Parse api.gravatar.com/v3 profile JSON."""
    if not isinstance(data, dict) or "hash" not in data:
        return None
    return {
        "display_name": data.get("display_name"),
        "about": data.get("about"),
        "location": data.get("location"),
        "profile_url": data.get("profile_url"),
        "avatar_url": data.get("avatar_url"),
    }


def parse_gravatar_legacy(data: dict) -> dict | None:
    """Parse the classic www.gravatar.com/{md5}.json response."""
    entry = (data or {}).get("entry") or []
    if not entry:
        return None
    e = entry[0]
    return {
        "display_name": e.get("displayName"),
        "about": e.get("aboutMe"),
        "location": e.get("currentLocation"),
        "profile_url": e.get("profileUrl"),
        "avatar_url": f"https://www.gravatar.com/avatar/{e.get('hash')}?s=200",
    }


def parse_github(data: dict) -> list[dict]:
    """Extract up to 3 matching accounts from GitHub user-search JSON."""
    items = (data or {}).get("items") or []
    return [
        {
            "login": i.get("login"),
            "url": f"https://github.com/{i.get('login')}",
            "avatar": i.get("avatar_url"),
        }
        for i in items[:3]
    ]


def parse_hibp(breaches: list) -> list[dict]:
    """Normalize a HIBP breachedaccount response."""
    out = []
    for b in breaches or []:
        out.append(
            {
                "name": b.get("Name") or b.get("Title") or "?",
                "date": (b.get("BreachDate") or "")[:10],
                "data": ", ".join((b.get("DataClasses") or [])[:4]),
            }
        )
    return out


# --- email fetchers (network) -----------------------------------------------------------


@ttl(3600)
async def fetch_gravatar(email: str) -> dict | None:
    """Public Gravatar profile for an email, or None. Tries v3 then legacy."""
    norm = email.strip().lower()
    md5 = hashlib.md5(norm.encode()).hexdigest()  # noqa: S324 (public hash, not security)
    sha256 = hashlib.sha256(norm.encode()).hexdigest()
    timeout = aiohttp.ClientTimeout(total=15)
    try:
        async with httpc.client(timeout=timeout) as session:
            try:
                async with session.get(
                    f"https://api.gravatar.com/v3/profiles/{sha256}"
                ) as resp:
                    if resp.status == 200:
                        return parse_gravatar_v3(await resp.json())
            except Exception as e:
                LOG.debug("gravatar v3 failed: %s", e)
            try:
                async with session.get(
                    f"https://www.gravatar.com/{md5}.json"
                ) as resp:
                    if resp.status == 200:
                        return parse_gravatar_legacy(await resp.json())
            except Exception as e:
                LOG.debug("gravatar legacy failed: %s", e)
    except Exception as e:
        LOG.debug("gravatar session failed: %s", e)
    return None


@ttl(3600)
async def fetch_github(email: str) -> list[dict] | None:
    """Accounts with that public email. None = check unavailable; [] = clean."""
    url = f"https://api.github.com/search/users?q={urllib.parse.quote(email)}"
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "osint-bot"}
    try:
        async with httpc.client(timeout=aiohttp.ClientTimeout(total=15)) as session:
            async with session.get(url, headers=headers) as resp:
                if resp.status == 200:
                    return parse_github(await resp.json())
                if resp.status in (403, 429):
                    LOG.debug("github rate limited")
                    return None
                return []
    except Exception as e:
        LOG.debug("github search failed: %s", e)
        return None


async def fetch_hibp(email: str, api_key: str) -> list[dict] | None:
    """Breaches containing the email. None = not checked; [] = no breaches."""
    if not api_key:
        return None
    url = (
        "https://haveibeenpwned.com/api/v3/breachedaccount/"
        f"{urllib.parse.quote(email)}?truncateResponse=false"
    )
    headers = {"hibp-api-key": api_key, "User-Agent": "telegram-osint-bot"}
    try:
        async with httpc.client(timeout=aiohttp.ClientTimeout(total=20)) as session:
            async with session.get(url, headers=headers) as resp:
                if resp.status == 200:
                    return parse_hibp(await resp.json())
                if resp.status == 404:
                    return []  # known-clean
                LOG.debug("hibp status %s", resp.status)
                return None
    except Exception as e:
        LOG.debug("hibp failed: %s", e)
        return None


# --- Hunter.io email verifier (optional key) -------------------------------------------


def parse_hunter(data: dict | None) -> dict | None:
    """Normalize a Hunter.io email-verifier response."""
    d = (data or {}).get("data")
    if not isinstance(d, dict) or "result" not in d:
        return None
    return {
        "result": d.get("result"),  # deliverable / undeliverable / risky / unknown
        "score": d.get("score"),
        "disposable": bool(d.get("disposable")),
        "webmail": bool(d.get("webmail")),
        "mx_records": bool(d.get("mx_records")),
        "smtp_check": bool(d.get("smtp_check")),
    }


async def fetch_hunter(email: str, api_key: str) -> dict | None:
    """Deliverability verdict for an address. None = not checked/unavailable."""
    if not api_key:
        return None
    url = (
        "https://api.hunter.io/v2/email-verifier"
        f"?email={urllib.parse.quote(email)}&api_key={urllib.parse.quote(api_key)}"
    )
    try:
        async with httpc.client(timeout=aiohttp.ClientTimeout(total=20)) as session:
            async with session.get(url) as resp:
                if resp.status != 200:
                    LOG.debug("hunter status %s", resp.status)
                    return None
                return parse_hunter(await resp.json(content_type=None))
    except Exception as e:
        LOG.debug("hunter failed: %s", e)
        return None


# --- Numverify phone cross-check (optional key) -----------------------------------------


def parse_numverify(data: dict | None) -> dict | None:
    """Normalize a numverify /api/validate response. Success payloads carry no
    'success' key; failures carry success=False plus an error object."""
    if not isinstance(data, dict) or data.get("success") is False or "valid" not in data:
        return None
    return {
        "valid": bool(data.get("valid")),
        "country_name": data.get("country_name") or None,
        "location": data.get("location") or None,
        "carrier": data.get("carrier") or None,
        "line_type": data.get("line_type") or None,
    }


async def fetch_numverify(e164: str, api_key: str) -> dict | None:
    """Live carrier/line-type cross-check. None = not checked/unavailable.
    The free tier is HTTP-only and expects the number without the '+'."""
    if not api_key:
        return None
    url = (
        "http://apilayer.net/api/validate"
        f"?access_key={urllib.parse.quote(api_key)}"
        f"&number={urllib.parse.quote(e164.lstrip('+'))}"
    )
    try:
        async with httpc.client(timeout=aiohttp.ClientTimeout(total=15)) as session:
            async with session.get(url) as resp:
                if resp.status != 200:
                    LOG.debug("numverify status %s", resp.status)
                    return None
                return parse_numverify(await resp.json(content_type=None))
    except Exception as e:
        LOG.debug("numverify failed: %s", e)
        return None
