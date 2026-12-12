"""Tests for the extended intelligence queries and the digest builder."""
import unittest

from services.digest import build_digest
from tests.helpers import CHAN_ID, GROUP_ID, make_fixture_db


def since_after_fixture_start() -> str:
    """A window that covers the second fixture day but not the first."""
    return "2026-12-01T12:00:00+00:00"


class Similarity(unittest.IsolatedAsyncioTestCase):
    async def test_similar_users_ordering_and_jaccard_inputs(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)

        rows = await db.similar_users(1, limit=10)  # Anna: in both chats
        # Eve shares BOTH chats with Anna (2/2), Bob shares only the group (1/1).
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["id"], 3)
        self.assertEqual(rows[0]["shared"], 2)
        self.assertEqual(rows[0]["total_a"], 2)  # Anna's chats
        self.assertEqual(rows[0]["total_b"], 2)  # Eve's chats -> Jaccard 100%
        self.assertEqual(rows[1]["id"], 2)
        self.assertEqual(rows[1]["shared"], 1)
        self.assertEqual(rows[1]["total_b"], 1)  # Bob -> Jaccard 50%

        jaccard_eve = rows[0]["shared"] / (
            rows[0]["total_a"] + rows[0]["total_b"] - rows[0]["shared"]
        )
        self.assertAlmostEqual(jaccard_eve, 1.0)

    async def test_most_connected(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)

        rows = await db.most_connected(10)
        self.assertGreaterEqual(len(rows), 2)
        self.assertEqual(rows[0]["chats"], 2)  # Anna and/or Eve
        ids_with_two = {r["id"] for r in rows if r["chats"] == 2}
        self.assertEqual(ids_with_two, {1, 3})


class Search(unittest.IsolatedAsyncioTestCase):
    async def test_search_hits(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)

        rows = await db.search_messages("bitcoin")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["user_id"], 2)
        self.assertEqual(rows[0]["chat_title"], "Test Group")

        rows = await db.search_messages("HELLO")  # case-insensitive
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["user_id"], 1)

    async def test_search_chat_filter(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)

        rows = await db.search_messages("hello", chat_id=CHAN_ID)
        self.assertEqual(rows, [])

    async def test_search_escapes_like_wildcards(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)

        # '%' and '_' must be treated literally, not as wildcards.
        self.assertEqual(await db.search_messages("100%"), [])
        self.assertEqual(await db.search_messages("h_llo"), [])
        # ...and a real multi-word phrase still matches.
        rows = await db.search_messages("hello world")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["user_id"], 1)


class ActivityAndExport(unittest.IsolatedAsyncioTestCase):
    async def test_active_posters(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)

        rows = await db.active_posters(since_after_fixture_start(), limit=10)
        ids = {r["id"] for r in rows}
        self.assertEqual(ids, {1, 2})
        for r in rows:
            self.assertEqual(r["cnt"], 1)

    async def test_export_rows(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)

        users = await db.export_users()
        self.assertEqual(len(users), 3)
        anna = next(u for u in users if u["id"] == 1)
        self.assertEqual(anna["chats_seen"], 2)
        self.assertIn("chats_seen", users[0].keys())

        chats = await db.export_chats()
        self.assertEqual(len(chats), 2)

        members = await db.export_members(GROUP_ID)
        self.assertEqual(len(members), 3)
        self.assertIn("status", members[0].keys())

        messages = await db.export_messages(chat_id=GROUP_ID, cap=100)
        self.assertEqual(len(messages), 2)
        self.assertIn("chat_title", messages[0].keys())
        self.assertEqual(messages[0]["chat_title"], "Test Group")


class Digest(unittest.IsolatedAsyncioTestCase):
    async def test_digest_queries(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)

        since = since_after_fixture_start()

        new_users = await db.new_users_since(since, limit=10)
        self.assertEqual({u["id"] for u in new_users}, {2, 3})  # Anna seen at T1

        renames = await db.renames_since(since, limit=10)
        self.assertEqual(len(renames), 1)
        self.assertEqual(renames[0]["user_id"], 1)
        self.assertIn("Ann", renames[0]["old_name"])
        self.assertEqual(renames[0]["username"], "anna")
        self.assertEqual(renames[0]["old_username"], "ann")

        sightings = await db.new_sightings_since(since, limit=10)
        self.assertEqual(len(sightings), 5)  # all sightings happened at T2

        new_chats = await db.new_chats_since(since, limit=10)
        self.assertEqual({c["id"] for c in new_chats}, {CHAN_ID})

        # a window after everything happened -> all queries empty
        self.assertEqual(await db.new_users_since("2027-01-01T00:00:00+00:00", 10), [])

    async def test_build_digest_returns_text(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)

        # Either the window covers the fixture data (sections present) or it
        # doesn't (the "quiet period" message) — both are valid digests.
        text = await build_digest(db, hours=48)
        self.assertIsInstance(text, str)
        self.assertIn("Digest", text)


if __name__ == "__main__":
    unittest.main()
