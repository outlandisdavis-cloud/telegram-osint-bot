"""Core DB layer tests: users, chats, sightings, messages, watches, stats."""
import unittest

from db import Database
from tests.helpers import CHAN_ID, GROUP_ID, T1, T2, make_fixture_db


class UsersAndNames(unittest.IsolatedAsyncioTestCase):
    async def test_name_history_and_change_detection(self) -> None:
        db = Database(":memory:")
        self.addAsyncCleanup(db.close)
        await db.init()

        change = await db.upsert_user(1, first_name="Ann", username="ann", now=T1)
        self.assertIsNone(change)  # first sight is not a "change"

        change = await db.upsert_user(
            1, first_name="Anna", username="anna", now=T2
        )
        self.assertIsNotNone(change)
        self.assertEqual(change.old_first, "Ann")
        self.assertEqual(change.new_first, "Anna")
        self.assertEqual(change.old_username, "ann")
        self.assertEqual(change.new_username, "anna")
        self.assertIn("@ann → @anna", change.text())

        history = await db.name_history(1, 10)
        self.assertEqual(len(history), 2)
        self.assertEqual(history[0]["first_name"], "Anna")  # newest first

    async def test_phone_and_premium_updates(self) -> None:
        db = Database(":memory:")
        self.addAsyncCleanup(db.close)
        await db.init()

        await db.upsert_user(7, first_name="Z", now=T1)
        await db.upsert_user(7, first_name="Z", phone="+15551234567", now=T2)
        row = await db.get_user(7)
        self.assertEqual(row["phone"], "+15551234567")

        # username lookups are case-insensitive
        await db.upsert_user(8, first_name="Y", username="Why", now=T1)
        self.assertEqual((await db.get_user_by_username("WHY"))["id"], 8)
        self.assertIsNone(await db.get_user_by_username("nope"))


class Sightings(unittest.IsolatedAsyncioTestCase):
    async def test_sighting_lifecycle_and_revive(self) -> None:
        db = Database(":memory:")
        self.addAsyncCleanup(db.close)
        await db.init()
        await db.upsert_chat(GROUP_ID, "supergroup", title="G", now=T1)

        first, prev = await db.record_sighting(GROUP_ID, 1, now=T1)
        self.assertTrue(first)
        self.assertIsNone(prev)

        first, prev = await db.record_sighting(GROUP_ID, 1, now=T2)
        self.assertFalse(first)
        self.assertEqual(prev, "member")

        await db.record_sighting(GROUP_ID, 1, status="kicked", now=T2)
        first, prev = await db.record_sighting(GROUP_ID, 1, revive=True, now=T2)
        self.assertEqual(prev, "kicked")
        chats = await db.user_chats(1)
        self.assertEqual(chats[0]["status"], "member")  # revived by posting

    async def test_chat_rename_detection(self) -> None:
        db = Database(":memory:")
        self.addAsyncCleanup(db.close)
        await db.init()

        self.assertIsNone(
            await db.upsert_chat(GROUP_ID, "supergroup", title="Old", now=T1)
        )
        change = await db.upsert_chat(
            GROUP_ID, "supergroup", title="New", username="newname", now=T2
        )
        self.assertIsNotNone(change)
        self.assertEqual(change.old_title, "Old")
        self.assertEqual(change.new_title, "New")
        self.assertEqual(change.new_username, "newname")

        # passing title=None keeps the stored title (no false change)
        self.assertIsNone(
            await db.upsert_chat(GROUP_ID, "supergroup", title=None, now=T2)
        )


class CrossReference(unittest.IsolatedAsyncioTestCase):
    async def test_common_chats(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)

        common = await db.common_chats(1, 2)  # Anna & Bob
        self.assertEqual(len(common), 1)
        self.assertEqual(common[0]["id"], GROUP_ID)

    async def test_overlap(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)

        ov = await db.overlap(GROUP_ID, CHAN_ID)
        # Anna and Eve are in both; Bob is only in the group.
        self.assertEqual({r["id"] for r in ov}, {1, 3})

    async def test_member_counts(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)

        # fixture already recorded 42 -> 45, so the next call sees 45 as prev
        self.assertEqual(await db.record_member_count(GROUP_ID, 50, now="2026-12-02T09:00:00+00:00"), 45)
        self.assertEqual(await db.record_member_count(GROUP_ID, 55, now="2026-12-02T12:00:00+00:00"), 50)
        self.assertEqual(len(await db.member_count_history(GROUP_ID, 10)), 4)


class Watches(unittest.IsolatedAsyncioTestCase):
    async def test_watch_add_remove_and_destination_drop(self) -> None:
        db = Database(":memory:")
        self.addAsyncCleanup(db.close)
        await db.init()
        await db.upsert_user(2, first_name="Bob", username="bob", now=T1)
        await db.upsert_chat(GROUP_ID, "supergroup", title="G", now=T1)

        self.assertTrue(await db.watch_add(1, 999, "user", 2))
        self.assertFalse(await db.watch_add(1, 999, "user", 2))  # idempotent
        self.assertTrue(await db.watch_add(1, 999, "chat", GROUP_ID))

        rows = await db.watches_for_user(2)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["chat_id"], 999)

        lst = await db.watch_list(1)
        self.assertEqual(len(lst), 2)
        kinds = {r["kind"] for r in lst}
        self.assertEqual(kinds, {"user", "chat"})
        bob_row = next(r for r in lst if r["kind"] == "user")
        self.assertEqual(bob_row["t_username"], "bob")

        self.assertTrue(await db.watch_remove(1, "user", 2))
        self.assertFalse(await db.watch_remove(1, "user", 2))

        await db.watch_add(5, 999, "user", 2)
        await db.drop_watches_for_destination(999)  # owner blocked the bot
        self.assertEqual(len(await db.watch_list(1)), 0)
        self.assertEqual(len(await db.watch_list(5)), 0)


class Stats(unittest.IsolatedAsyncioTestCase):
    async def test_chat_stats_and_global_stats(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)

        st = await db.chat_stats(GROUP_ID)
        self.assertEqual(st["msgs"], 2)
        self.assertEqual(st["seen"], 3)

        g = await db.stats()
        self.assertEqual(g["users"], 3)
        self.assertEqual(g["groups"], 1)
        self.assertEqual(g["channels"], 1)
        self.assertEqual(g["messages"], 2)
        self.assertEqual(g["sightings"], 5)  # 3 group + 2 channel


if __name__ == "__main__":
    unittest.main()
