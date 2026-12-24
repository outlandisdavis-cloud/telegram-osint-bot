"""Core DB layer tests: users, chats, sightings, messages, watches, stats."""
import unittest

from db import Database
from tests.helpers import GROUP_ID, T1, T2, make_fixture_db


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


class ExistingDatabase(unittest.IsolatedAsyncioTestCase):
    async def test_legacy_group_tables_still_open(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)
        row = await db.get_user(1)
        self.assertEqual(row["username"], "anna")
        chat = await db.get_chat(GROUP_ID)
        self.assertEqual(chat["title"], "Test Group")


if __name__ == "__main__":
    unittest.main()
