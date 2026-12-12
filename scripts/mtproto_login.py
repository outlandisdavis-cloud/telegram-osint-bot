"""One-time login for the MTProto ("OSINT anyone") layer.

Interactive mode (run in a real terminal — prompts for everything):

    python scripts/mtproto_login.py

Two-step mode (lets someone drive the login for you through chat):

    # step 1: request the code (Telegram sends it to your device)
    python scripts/mtproto_login.py --phone +15551234567

    # step 2: complete the login with the code you received
    python scripts/mtproto_login.py --phone +15551234567 --code 12345
    # ...add --password "your 2FA password" if two-factor auth is enabled

The session file (<TG_SESSION>.session) grants FULL access to that Telegram
account: keep it private, never commit it (.gitignore already excludes it).
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from dotenv import load_dotenv  # noqa: E402

load_dotenv(os.path.join(ROOT, ".env"))

STATE_PATH = "/tmp/opencode/mtproto_login_state.json"


def _credentials() -> tuple[int, str, str]:
    api_id = os.getenv("TG_API_ID", "").strip()
    api_hash = os.getenv("TG_API_HASH", "").strip()
    session = os.getenv("TG_SESSION", "mtproto").strip() or "mtproto"
    if not api_id.isdigit() or not api_hash:
        print("TG_API_ID / TG_API_HASH are missing or invalid.\n")
        print("Get them at https://my.telegram.org → API development tools,")
        print("then put TG_API_ID=... and TG_API_HASH=... into .env and retry.")
        sys.exit(1)
    return int(api_id), api_hash, session


def _client_for(api_id: int, api_hash: str, session: str):
    from telethon import TelegramClient

    return TelegramClient(os.path.join(ROOT, session), api_id, api_hash)


def _finalize(client, session: str) -> int:
    session_path = os.path.join(ROOT, f"{session}.session")
    if os.path.exists(session_path):
        os.chmod(session_path, 0o600)
    try:
        os.remove(STATE_PATH)
    except OSError:
        pass
    return 0


async def _interactive(api_id: int, api_hash: str, session: str) -> int:
    client = _client_for(api_id, api_hash, session)
    await client.start()  # interactive: phone → code → 2FA password (if set)
    me = await client.get_me()
    name = " ".join(p for p in (me.first_name, me.last_name) if p)
    print(f"\n✅ Logged in as {name} (@{me.username or 'no username'}, id {me.id})")
    print(f"Session saved: {session}.session")
    print("Restart the bot to activate the MTProto layer (/lookup, /scan, ...).")
    return _finalize(client, session)


async def _send_code(api_id: int, api_hash: str, session: str, phone: str) -> int:
    client = _client_for(api_id, api_hash, session)
    await client.connect()
    if await client.is_user_authorized():
        print("✅ This session is already authorized — nothing to do.")
        return 0
    sent = await client.send_code_request(phone)
    with open(STATE_PATH, "w") as fh:
        json.dump({"phone": phone, "phone_code_hash": sent.phone_code_hash}, fh)
    print(f"📨 Login code sent to {phone}.")
    print(f"Next: python scripts/mtproto_login.py --phone {phone} --code <code>")
    print("(codes expire after a few minutes)")
    await client.disconnect()
    return 0


async def _sign_in(
    api_id: int, api_hash: str, session: str, phone: str, code: str, password: str | None
) -> int:
    from telethon.errors import SessionPasswordNeededError
    from telethon.tl.functions.auth import SignInRequest

    try:
        with open(STATE_PATH) as fh:
            state = json.load(fh)
    except OSError:
        print("No pending code request found — run the --phone step first.")
        return 1
    if state.get("phone") != phone:
        print("Phone number doesn't match the pending code request. Start over.")
        return 1

    client = _client_for(api_id, api_hash, session)
    await client.connect()
    try:
        await client(
            SignInRequest(
                phone_number=phone,
                phone_code_hash=state["phone_code_hash"],
                phone_code=code,
            )
        )
    except SessionPasswordNeededError:
        if not password:
            print("🔐 Two-factor auth is enabled — rerun with --password \"...\"")
            await client.disconnect()
            return 1
        await client.sign_in(password=password)

    me = await client.get_me()
    name = " ".join(p for p in (me.first_name, me.last_name) if p)
    print(f"\n✅ Logged in as {name} (@{me.username or 'no username'}, id {me.id})")
    print(f"Session saved: {session}.session — restart the bot to activate it.")
    await client.disconnect()
    return _finalize(client, session)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="One-time MTProto login for the OSINT bot."
    )
    parser.add_argument(
        "--phone", help="phone in international format, e.g. +15551234567"
    )
    parser.add_argument("--code", help="the login code Telegram sent you")
    parser.add_argument("--password", help="2FA password (if enabled)")
    args = parser.parse_args()

    api_id, api_hash, session = _credentials()

    if args.phone and args.code:
        return asyncio.run(
            _sign_in(api_id, api_hash, session, args.phone, args.code, args.password)
        )
    if args.phone:
        return asyncio.run(_send_code(api_id, api_hash, session, args.phone))
    return asyncio.run(_interactive(api_id, api_hash, session))


if __name__ == "__main__":
    raise SystemExit(main())
