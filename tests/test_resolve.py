"""Tests for target resolution and membership-transition descriptions."""
import unittest

from collectors.middleware import describe_transition
from db import Database
from tests.helpers import T1
from utils.resolve import resolve_target


class FakeChat:
    id = -100999
    type = "supergroup"
    title = "G"
    username = "gg"


class ResolveTarget(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.db = Database(":memory:")
        await self.db.init()
        await self.db.upsert_user(10, first_name="Zoe", username="zoe", now=T1)
        await self.db.upsert_chat(-100999, "supergroup", title="G", username="gg", now=T1)

    async def asyncTearDown(self) -> None:
        await self.db.close()

    async def test_by_username(self) -> None:
        t = await resolve_target(self.db, "@zoe", None)
        self.assertIsNotNone(t)
        self.assertEqual((t.kind, t.id), ("user", 10))

        t = await resolve_target(self.db, "zoe", None)
        self.assertIsNotNone(t)
        self.assertEqual((t.kind, t.id), ("user", 10))

        t = await resolve_target(self.db, "@gg", None)
        self.assertIsNotNone(t)
        self.assertEqual((t.kind, t.id), ("chat", -100999))

        self.assertIsNone(await resolve_target(self.db, "@unknown", None))

    async def test_by_numeric_id(self) -> None:
        t = await resolve_target(self.db, "10", None)
        self.assertEqual((t.kind, t.id), ("user", 10))

        t = await resolve_target(self.db, "-100999", None)
        self.assertEqual((t.kind, t.id), ("chat", -100999))

        # raw (positive) form of a -100-prefixed supergroup/channel id
        t = await resolve_target(self.db, "999", None)
        self.assertIsNotNone(t)
        self.assertEqual((t.kind, t.id), ("chat", -100999))

        self.assertIsNone(await resolve_target(self.db, "42", None))

    async def test_current_chat_fallback(self) -> None:
        t = await resolve_target(self.db, None, None, current_chat=FakeChat())
        self.assertIsNotNone(t)
        self.assertEqual((t.kind, t.id), ("chat", -100999))

        # no args + private chat -> nothing to resolve
        self.assertIsNone(await resolve_target(self.db, None, None))


class DescribeTransition(unittest.TestCase):
    def test_known_transitions(self) -> None:
        self.assertEqual(describe_transition(None, "member"), "joined (first time seen here)")
        self.assertEqual(describe_transition("left", "member"), "joined")
        self.assertEqual(describe_transition("member", "kicked"), "was removed")
        self.assertEqual(describe_transition("kicked", "left"), "was unbanned")

    def test_same_status_and_unknown(self) -> None:
        self.assertIn(
            "updated their membership", describe_transition("member", "member")
        )
        text = describe_transition("member", "restricted")
        self.assertIn("restricted", text)


if __name__ == "__main__":
    unittest.main()
