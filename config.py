"""Central configuration, loaded from the environment / .env file."""
from __future__ import annotations

import os

from dotenv import load_dotenv

ROOT = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(ROOT, ".env"))

BOT_TOKEN: str = os.getenv("BOT_TOKEN", "").strip()
DB_PATH: str = os.path.join(ROOT, os.getenv("DB_PATH", "osint.db").strip() or "osint.db")
LOG_DIR: str = os.path.join(ROOT, "logs")
LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO").strip().upper()
ACCESS_MODE: str = os.getenv("ACCESS_MODE", "private").strip().lower()

# Maximum stored characters of any message's text/caption.
TEXT_SNIPPET_LIMIT: int = 512


def _parse_ids(raw: str) -> set[int]:
    out: set[int] = set()
    for part in raw.replace(" ", "").split(","):
        if part.lstrip("-").isdigit():
            out.add(int(part))
    return out


ADMIN_IDS: set[int] = _parse_ids(os.getenv("ADMIN_IDS", ""))


def _parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


STORE_MESSAGE_TEXT: bool = _parse_bool(os.getenv("STORE_MESSAGE_TEXT"), True)


def _parse_int(raw: str | None, default: int) -> int:
    try:
        return int(raw) if raw else default
    except ValueError:
        return default


SNAPSHOT_INTERVAL_MIN: int = max(1, _parse_int(os.getenv("SNAPSHOT_INTERVAL_MIN"), 30))

# --- MTProto (user-account) layer: live lookups of arbitrary targets -----------

TG_API_ID_RAW: str = os.getenv("TG_API_ID", "").strip()
TG_API_HASH: str = os.getenv("TG_API_HASH", "").strip()
TG_SESSION: str = os.getenv("TG_SESSION", "mtproto").strip() or "mtproto"

TG_API_ID: int | None = None
if TG_API_ID_RAW.isdigit():
    TG_API_ID = int(TG_API_ID_RAW)

MTPROTO_ENABLED: bool = bool(TG_API_ID and TG_API_HASH)
SESSION_BASE: str = os.path.join(ROOT, TG_SESSION)
SESSION_FILE: str = f"{SESSION_BASE}.session"

# --- governance & retention -------------------------------------------------------

# Days to keep stored message text (0 = keep forever). Audit log has its own window.
RETENTION_DAYS: int = max(0, _parse_int(os.getenv("RETENTION_DAYS"), 90))
AUDIT_RETENTION_DAYS: int = max(30, _parse_int(os.getenv("AUDIT_RETENTION_DAYS"), 365))
# Hours a /purpose statement stays valid before sensitive commands ask again.
PURPOSE_TTL_HOURS: int = max(1, _parse_int(os.getenv("PURPOSE_TTL_HOURS"), 8))
# Rate limits per admin, counted over the last hour (attempts, including refused ones).
GUARD_SENSITIVE_PER_HOUR: int = max(1, _parse_int(os.getenv("GUARD_SENSITIVE_PER_HOUR"), 30))
GUARD_PHONE_PER_HOUR: int = max(1, _parse_int(os.getenv("GUARD_PHONE_PER_HOUR"), 10))

# --- scheduled re-checks ------------------------------------------------------------

RECHECK_HOURS: int = max(1, _parse_int(os.getenv("RECHECK_HOURS"), 168))
RECHECK_MAX_USERNAMES: int = max(1, _parse_int(os.getenv("RECHECK_MAX_USERNAMES"), 5))

# Optional: Have I Been Pwned API key for /email breach checks.
# Get one at https://haveibeenpwned.com/API/Key — empty disables breach checks.
HIBP_API_KEY: str = os.getenv("HIBP_API_KEY", "").strip()

# User-Agent for the Wikipedia/Wikidata fallback. Wikimedia refuses requesters
# with no contactable identifier, so put your own URL or address here.
WIKI_USER_AGENT: str = (
    os.getenv(
        "WIKI_USER_AGENT",
        "telegram-osint-bot/1.0 (+https://www.mediawiki.org/wiki/API:Etiquette)",
    ).strip()
    or "telegram-osint-bot/1.0 (+https://www.mediawiki.org/wiki/API:Etiquette)"
)

# Optional keys for /ip and /domain enrichment (all free tiers):
#   https://www.abuseipdb.com/account/api
ABUSEIPDB_API_KEY: str = os.getenv("ABUSEIPDB_API_KEY", "").strip()
#   https://www.virustotal.com/gui/my-apikey
VIRUSTOTAL_API_KEY: str = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
#   https://etherscan.io/myapikey
ETHERSCAN_API_KEY: str = os.getenv("ETHERSCAN_API_KEY", "").strip()
# Optional keys for /ip, /email and /phone enrichment:
#   https://account.shodan.io/ (full host records; InternetDB stays keyless)
SHODAN_API_KEY: str = os.getenv("SHODAN_API_KEY", "").strip()
#   https://hunter.io/api-keys (email deliverability verifier)
HUNTER_IO_KEY: str = os.getenv("HUNTER_IO_KEY", "").strip()
#   https://numverify.com/product (live carrier/line-type cross-check)
NUMVERIFY_API_KEY: str = os.getenv("NUMVERIFY_API_KEY", "").strip()

# Catalog for the /keys status board: what each optional key unlocks,
# where to get it, and what it costs (checked 2026-12).
OPTIONAL_API_KEYS: tuple[dict, ...] = (
    {
        "env": "HIBP_API_KEY",
        "label": "Have I Been Pwned — breach checks in /email",
        "url": "https://haveibeenpwned.com/API/Key",
        "cost": "low-cost subscription (~US$3.50/mo)",
    },
    {
        "env": "ABUSEIPDB_API_KEY",
        "label": "AbuseIPDB — IP reputation in /ip",
        "url": "https://www.abuseipdb.com/account/api",
        "cost": "free tier (1,000 checks/day)",
    },
    {
        "env": "VIRUSTOTAL_API_KEY",
        "label": "VirusTotal — domain reputation in /domain",
        "url": "https://www.virustotal.com/gui/my-apikey",
        "cost": "free tier (500 lookups/day)",
    },
    {
        "env": "ETHERSCAN_API_KEY",
        "label": "Etherscan — wallet activity dates in /eth",
        "url": "https://etherscan.io/myapikey",
        "cost": "free tier (5 calls/sec)",
    },
    {
        "env": "SHODAN_API_KEY",
        "label": "Shodan — full host records in /ip (OS, banners, last scan)",
        "url": "https://account.shodan.io/",
        "cost": "paid membership (~US$69 one-time); InternetDB works without it",
    },
    {
        "env": "HUNTER_IO_KEY",
        "label": "Hunter.io — deliverability verification in /email",
        "url": "https://hunter.io/api-keys",
        "cost": "free tier (50 verifications/mo)",
    },
    {
        "env": "NUMVERIFY_API_KEY",
        "label": "Numverify — live carrier/line-type cross-check in /phone",
        "url": "https://numverify.com/product",
        "cost": "free tier (100 requests/mo, HTTP only)",
    },
)

# Optional daily digest: hour (UTC, 0-23) at which a 24h roll-up is delivered
# to each ADMIN_IDS user in PM. Empty or invalid = disabled.
DIGEST_HOUR_RAW: str = os.getenv("DIGEST_DAILY_HOUR", "").strip()
DIGEST_DAILY_HOUR: int | None = None
if DIGEST_HOUR_RAW.lstrip("-").isdigit():
    DIGEST_DAILY_HOUR = int(DIGEST_HOUR_RAW)


def validate() -> list[str]:
    """Return a list of configuration problems (empty means all good)."""
    problems: list[str] = []
    if not BOT_TOKEN:
        problems.append(
            "BOT_TOKEN is not set — create a bot via @BotFather (/newbot) "
            "and put the token in .env (see .env.example)."
        )
    if ACCESS_MODE not in ("private", "public"):
        problems.append("ACCESS_MODE must be 'private' or 'public'.")
    if ACCESS_MODE == "private" and not ADMIN_IDS:
        problems.append(
            "ACCESS_MODE=private but ADMIN_IDS is empty — nobody will be able to "
            "use commands. Temporarily set ACCESS_MODE=public, send /id to the "
            "bot, then fill ADMIN_IDS and switch back."
        )
    if DIGEST_HOUR_RAW and (
        DIGEST_DAILY_HOUR is None or not (0 <= DIGEST_DAILY_HOUR <= 23)
    ):
        problems.append("DIGEST_DAILY_HOUR must be an hour 0-23 (or empty to disable).")
    if DIGEST_DAILY_HOUR is not None and not ADMIN_IDS:
        problems.append(
            "DIGEST_DAILY_HOUR is set but ADMIN_IDS is empty — the daily digest "
            "has nowhere to be delivered."
        )
    if bool(TG_API_ID_RAW) != bool(TG_API_HASH):
        problems.append("TG_API_ID and TG_API_HASH must be set together (or left empty).")
    if MTPROTO_ENABLED and not os.path.exists(SESSION_FILE):
        problems.append(
            "MTProto credentials set but session file missing — run "
            "`python scripts/mtproto_login.py` once and restart."
        )
    return problems
