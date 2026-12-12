"""Shared fixtures for the test suite.

Env vars are set BEFORE any project import so config.py picks them up.
"""
import os

os.environ.setdefault("BOT_TOKEN", "123456:dummy-token-for-tests")
os.environ.setdefault("STORE_MESSAGE_TEXT", "true")
os.environ.setdefault("ACCESS_MODE", "public")

from db import Database  # noqa: E402

T1 = "2026-12-01T00:00:00+00:00"
T2 = "2026-12-02T00:00:00+00:00"
T3 = "2026-12-02T06:00:00+00:00"

GROUP_ID = -100123
CHAN_ID = -100456


async def make_fixture_db() -> Database:
    """A small deterministic world:

    chats:  Test Group (@testgroup, GROUP_ID), Chan (@testchan, CHAN_ID)
    users:  1 Anna (@anna, renamed from Ann/@ann), 2 Bob (@bob), 3 Eve
    membership: Anna & Eve in BOTH chats; Bob only in the group.
    """
    db = Database(":memory:")
    await db.init()

    await db.upsert_chat(GROUP_ID, "supergroup", title="Test Group", username="testgroup", now=T1)
    await db.upsert_user(1, first_name="Ann", username="ann", now=T1)
    await db.upsert_user(1, first_name="Anna", username="anna", now=T2)  # rename!

    await db.record_sighting(GROUP_ID, 1, now=T2)
    await db.record_message(GROUP_ID, 10, 1, T2, "hello world")
    await db.bump_msg_count(GROUP_ID, 1)

    await db.upsert_user(2, first_name="Bob", username="bob", now=T2)
    await db.record_sighting(GROUP_ID, 2, now=T2)
    await db.record_message(GROUP_ID, 11, 2, T2, "bitcoin address: bc1qxy...")
    await db.bump_msg_count(GROUP_ID, 2)

    await db.upsert_chat(CHAN_ID, "channel", title="Chan", username="testchan", now=T2)
    await db.record_sighting(CHAN_ID, 1, now=T2)

    await db.upsert_user(3, first_name="Eve", now=T2)
    await db.record_sighting(GROUP_ID, 3, now=T2)
    await db.record_sighting(CHAN_ID, 3, now=T2)

    await db.record_member_count(GROUP_ID, 42, now=T2)
    await db.record_member_count(GROUP_ID, 45, now=T3)
    return db
