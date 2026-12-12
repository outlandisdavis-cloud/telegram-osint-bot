"""MTProto (user-account) layer: resolve and scrape ARBITRARY Telegram targets.

Powered by a Telethon client using the owner's own account session (created
once via scripts/mtproto_login.py). This is what makes "OSINT anyone" possible:

  - resolve any public @username (users, channels, groups) to real IDs/profiles
  - check whether a phone number is registered, get the linked account
  - read the participant list of public channels/supergroups WITHOUT joining

Telegram's ToS technically disallows automating personal accounts; read-only,
moderate usage is standard practice in the OSINT community but the ban risk
belongs to the account owner. Everything resolved is upserted into the shared
SQLite database, so the bot's existing analytics apply to external targets.
"""
from __future__ import annotations

import logging
import os

import config
from db import Database
from utils.fmt import utcnow

LOG = logging.getLogger("mtproto")

_client = None  # TelegramClient | None


def enabled() -> bool:
    return bool(config.TG_API_ID and config.TG_API_HASH)


def client():
    return _client


async def start() -> None:
    """Connect the MTProto client if credentials + session exist."""
    global _client
    if not enabled():
        LOG.info(
            "MTProto disabled — /lookup falls back to public t.me previews. "
            "Set TG_API_ID/TG_API_HASH and run scripts/mtproto_login.py to enable."
        )
        return
    if not os.path.exists(config.SESSION_FILE):
        LOG.warning(
            "MTProto credentials set but %s not found — run scripts/mtproto_login.py.",
            config.SESSION_FILE,
        )
        return

    from telethon import TelegramClient

    global_session = TelegramClient(
        config.SESSION_BASE, config.TG_API_ID, config.TG_API_HASH
    )
    await global_session.connect()
    if not await global_session.is_user_authorized():
        LOG.warning("MTProto session invalid/expired — re-run scripts/mtproto_login.py.")
        await global_session.disconnect()
        return

    _client = global_session
    me = await _client.get_me()
    LOG.info(
        "MTProto up as %s",
        getattr(me, "username", None) or getattr(me, "first_name", "?"),
    )


async def stop() -> None:
    global _client
    if _client is not None:
        await _client.disconnect()
        _client = None


# --- ID conversion --------------------------------------------------------------


def bot_api_id(entity) -> int:
    """Convert a Telethon entity id to the Bot API id convention our DB uses.

    users keep their positive id; channels/supergroups get -100<id>;
    small (basic) groups get -<id>.
    """
    if hasattr(entity, "megagroup") or hasattr(entity, "broadcast"):
        return int(f"-100{entity.id}")  # Channel / supergroup
    if hasattr(entity, "title"):
        return -int(entity.id)  # basic group (telethon Chat)
    return int(entity.id)  # User


# --- DB ingestion ----------------------------------------------------------------


async def ingest_user(db: Database, user) -> None:
    """Upsert a Telethon User into the shared DB (deleted accounts named consistently)."""
    if getattr(user, "deleted", False):
        await db.upsert_user(
            int(user.id), first_name="Deleted Account", is_bot=False, now=None
        )
        return
    await db.upsert_user(
        int(user.id),
        first_name=getattr(user, "first_name", None),
        last_name=getattr(user, "last_name", None),
        username=getattr(user, "username", None),
        is_bot=bool(getattr(user, "bot", False)),
        is_premium=bool(getattr(user, "premium", False)),
        phone=getattr(user, "phone", None),
    )


async def ingest_chat(db: Database, entity) -> int:
    """Upsert a Telethon Channel/Chat; returns the Bot API id. Marks bot_in_chat=0
    (the bot itself is not a member — this chat was discovered externally)."""
    ch_id = bot_api_id(entity)
    if hasattr(entity, "megagroup") and entity.megagroup:
        kind = "supergroup"
    elif hasattr(entity, "broadcast"):
        kind = "channel"
    else:
        kind = "group"
    await db.upsert_chat(
        ch_id,
        kind,
        title=getattr(entity, "title", None),
        username=getattr(entity, "username", None),
    )
    await db.set_bot_in_chat(ch_id, False)
    return ch_id


# --- live lookups -----------------------------------------------------------------


async def lookup_username(db: Database, username: str) -> dict:
    """Resolve any public username via the user account. Raises ValueError if
    the entity does not exist. Returns a raw card dict (formatted elsewhere)."""
    from telethon.tl.functions.channels import GetFullChannelRequest
    from telethon.tl.functions.users import GetFullUserRequest

    username = username.strip().lstrip("@")
    entity = await _client.get_entity(username)

    if hasattr(entity, "first_name"):  # telethon User always has this attribute
        await ingest_user(db, entity)
        about = None
        try:
            full = await _client(GetFullUserRequest(entity))
            about = getattr(full.full_user, "about", None)
        except Exception:
            pass
        photo = await download_photo(entity)
        await store_photo(db, int(entity.id), photo)
        return {
            "type": "user",
            "id": int(entity.id),
            "first_name": getattr(entity, "first_name", None),
            "last_name": getattr(entity, "last_name", None),
            "username": getattr(entity, "username", None),
            "phone": getattr(entity, "phone", None),
            "premium": bool(getattr(entity, "premium", False)),
            "is_bot": bool(getattr(entity, "bot", False)),
            "about": about,
            "status": getattr(entity, "status", None),
            "photo": photo,
        }

    # Channel / supergroup / basic group
    ch_id = await ingest_chat(db, entity)
    about, participants = None, None
    try:
        full = await _client(GetFullChannelRequest(entity))
        about = getattr(full.full_chat, "about", None)
        participants = getattr(full.full_chat, "participants_count", None)
    except Exception:
        pass
    return {
        "type": "chat",
        "id": ch_id,
        "raw_id": int(entity.id),
        "chat_type": "channel" if hasattr(entity, "broadcast") else (
            "supergroup" if getattr(entity, "megagroup", False) else "group"
        ),
        "title": getattr(entity, "title", None),
        "username": getattr(entity, "username", None),
        "about": about,
        "participants_count": participants,
        "photo": await download_photo(entity),
    }


async def lookup_phone(db: Database, phone: str) -> dict | None:
    """Check whether a phone number is on Telegram; returns a user card or None.

    The contact is removed from the account again immediately after the check.
    """
    from telethon.tl.functions.contacts import DeleteContactsRequest, ImportContactsRequest
    from telethon.tl.types import InputPhoneContact

    digits = "".join(c for c in phone if c.isdigit())
    normalized = f"+{digits}"

    result = await _client(
        ImportContactsRequest([InputPhoneContact(client_id=0, phone=normalized)])
    )
    if not result.users:
        return None

    user = result.users[0]
    await ingest_user(db, user)

    # Clean up: don't leave the checked number in the account's contact list.
    try:
        from telethon.tl.types import InputUser

        await _client(DeleteContactsRequest(id=[InputUser(user.id, user.access_hash)]))
    except Exception as e:
        LOG.debug("contact cleanup failed (harmless): %s", e)

    photo = await download_photo(user)
    await store_photo(db, int(user.id), photo)
    return {
        "type": "user",
        "id": int(user.id),
        "first_name": getattr(user, "first_name", None),
        "last_name": getattr(user, "last_name", None),
        "username": getattr(user, "username", None),
        "phone": normalized,
        "premium": bool(getattr(user, "premium", False)),
        "is_bot": False,
        "about": None,
        "status": getattr(user, "status", None),
        "photo": photo,
    }


async def download_photo(entity) -> bytes | None:
    """Profile photo bytes, or None. Never raises."""
    try:
        data = await _client.download_profile_photo(entity, file=bytes)
        return data or None
    except Exception as e:
        LOG.debug("photo download failed: %s", e)
        return None


async def store_photo(db: Database, user_id: int, data: bytes | None) -> None:
    """Fingerprint a profile photo so alt accounts can be matched later."""
    if not data:
        return
    from services import media_intel

    if not media_intel.available():
        return
    phash = media_intel.dhash(data)
    if phash:
        await db.set_user_photo(user_id, phash)


async def resolve_for_scan(username: str):
    """Resolve a username to an entity suitable for participant scanning."""
    return await _client.get_entity(username.strip().lstrip("@"))


async def scan_participants(
    db: Database, entity, limit: int, progress=None
) -> tuple[int, int, list[int]]:
    """Harvest up to `limit` participants of a channel/supergroup into the DB.

    Returns (scanned, newly_seen, gone_ids) where gone_ids are members recorded
    by an earlier scan that this scan did not see again — membership churn.
    Works on public chats without membership; private chats require the account
    to be a member.
    """
    ch_id = await ingest_chat(db, entity)
    started = utcnow()
    scanned = 0
    newly_seen = 0
    seen_ids: set[int] = set()
    async for user in _client.iter_participants(entity, limit=limit):
        scanned += 1
        seen_ids.add(int(user.id))
        if progress is not None and scanned % 250 == 0:
            progress(scanned)
        await ingest_user(db, user)
        first, _prev = await db.record_sighting(ch_id, int(user.id), status="member")
        if first:
            newly_seen += 1

    gone: list[int] = []
    if scanned:
        await db.record_member_count(ch_id, scanned)
        prior = await db.chat_member_ids_before(ch_id, started)
        gone = sorted(prior - seen_ids)
    return scanned, newly_seen, gone
