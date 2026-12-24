"""Governance: purpose gating, do-not-target list, rate limits, audit trail,
retention, and full-text search (including delete/update triggers)."""
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import config
from db import Database
from services import guard
from services.audit import command_of
from services.guard import valid_purpose
from services.retention import run_once
from tests.helpers import GROUP_ID, T1, T2, make_fixture_db
from utils.parse import normalize_identifier


def _msg(user_id: int = 1) -> SimpleNamespace:
    return SimpleNamespace(from_user=SimpleNamespace(id=user_id))


def _ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")


class Normalize(unittest.TestCase):
    def test_identifiers_normalize_consistently(self) -> None:
        self.assertEqual(normalize_identifier("@Durov"), "durov")
        self.assertEqual(normalize_identifier("DUROV"), "durov")
        self.assertEqual(normalize_identifier("+1 (555) 123-4567"), "+15551234567")
        self.assertEqual(normalize_identifier("Someone@Example.COM"), "someone@example.com")
        self.assertEqual(normalize_identifier("Example.com/"), "example.com")

    def test_purpose_validation(self) -> None:
        self.assertTrue(valid_purpose("verifying a seller before a payment"))
        self.assertTrue(valid_purpose("checking /whois output for a vendor"))
        self.assertFalse(valid_purpose("hi"))
        self.assertFalse(valid_purpose("   "))
        self.assertFalse(valid_purpose("x" * 201))
        self.assertFalse(valid_purpose("/investigate durov /email a@b.com /sherlock durov"))
        self.assertFalse(valid_purpose("/purpose verifying a seller before paying"))

    def test_command_parsing(self) -> None:
        self.assertEqual(command_of("/phone@osint_bot +1555 1234567"), ("phone", "+1555 1234567"))
        self.assertEqual(command_of("/audit"), ("audit", ""))


class PurposeAndDnt(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.db = Database(":memory:")
        await self.db.init()

    async def asyncTearDown(self) -> None:
        await self.db.close()

    async def test_purpose_expires(self) -> None:
        await self.db.set_purpose(1, "verifying a seller before a payment")
        self.assertIsNotNone(await self.db.get_purpose(1, 8))
        await self.db.set_purpose(2, "old reason for a stale check")
        await self.db._conn.execute(
            "UPDATE settings SET ts = ? WHERE key = 'purpose:2'", (_ago(0)[:10] + "T00:00:00+00:00",)
        )
        self.assertIsNone(await self.db.get_purpose(2, 0))

    async def test_dnt_add_note_remove(self) -> None:
        self.assertTrue(await self.db.dnt_add("durov", "my own account"))
        self.assertFalse(await self.db.dnt_add("durov", "again"))
        self.assertEqual(await self.db.dnt_note("durov"), "my own account")
        self.assertIsNone(await self.db.dnt_note("nobody"))
        self.assertTrue(await self.db.dnt_remove("durov"))
        self.assertIsNone(await self.db.dnt_note("durov"))

    async def test_guard_refuses_without_purpose(self) -> None:
        refusal = await guard.check(_msg(), self.db, "lookup", "@durov")
        self.assertIn("Purpose required", refusal)

    async def test_guard_refuses_dnt_and_allows_otherwise(self) -> None:
        await self.db.set_purpose(1, "verifying a seller before a payment")
        await self.db.dnt_add("durov", "")
        self.assertIn("do-not-target", await guard.check(_msg(), self.db, "lookup", "@Durov"))
        self.assertIsNone(await guard.check(_msg(), self.db, "lookup", "@someone_else"))

    async def test_guard_ignores_non_sensitive_commands(self) -> None:
        self.assertIsNone(await guard.check(_msg(), self.db, "whois_db", "@anyone"))
        self.assertIsNone(await guard.check(_msg(), self.db, "btc", None))

    async def test_phone_rate_limit(self) -> None:
        await self.db.set_purpose(1, "verifying a seller before a payment")
        for _ in range(config.GUARD_PHONE_PER_HOUR + 1):
            await self.db.audit_add(1, "phone", "+15551234567", None)
        refusal = await guard.check(_msg(), self.db, "phone", "+15551234567")
        self.assertIn("Phone-check limit", refusal)

    async def test_lookup_with_phone_counts_toward_phone_limit(self) -> None:
        await self.db.audit_add(1, "lookup", "+15551234567", None)
        self.assertEqual(await self.db.audit_phone_count(1, 1), 1)
        await self.db.audit_add(1, "lookup", "@durov", None)
        self.assertEqual(await self.db.audit_phone_count(1, 1), 1)  # usernames don't count


class AuditTrail(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.db = Database(":memory:")
        await self.db.init()

    async def asyncTearDown(self) -> None:
        await self.db.close()

    async def test_audit_recent_and_purge(self) -> None:
        await self.db.audit_add(7, "whois", "@durov", "checking a contact")
        rows = await self.db.audit_recent(7, 5)
        self.assertEqual(rows[0]["command"], "whois")
        self.assertEqual(rows[0]["purpose"], "checking a contact")

        await self.db._conn.execute("UPDATE audit_log SET ts = ?", (_ago(400),))
        self.assertEqual(await self.db.audit_purge(365), 1)
        self.assertEqual(await self.db.audit_recent(7, 5), [])


class Retention(unittest.IsolatedAsyncioTestCase):
    async def test_old_messages_are_purged_and_fts_follows(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)
        await db.record_message(GROUP_ID, 99, 1, _ago(400), "ancient secret phrase")
        self.assertEqual(len(await db.search_messages("ancient secret")), 1)

        messages, _audit = await run_once(db)
        self.assertGreaterEqual(messages, 1)
        self.assertEqual(await db.search_messages("ancient secret"), [])
        # recent fixture messages survive
        self.assertEqual(len(await db.search_messages("bitcoin")), 1)


class FullTextSearch(unittest.IsolatedAsyncioTestCase):
    async def test_prefix_and_updates(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)
        self.assertEqual(len(await db.search_messages("bitc")), 1)  # prefix match
        await db.mark_edited(GROUP_ID, 11, T2, "now about ethereum")
        self.assertEqual(await db.search_messages("bitcoin"), [])
        self.assertEqual(len(await db.search_messages("ethereum")), 1)

    async def test_hostile_input_is_safe(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)
        self.assertEqual(await db.search_messages('" OR 1=1 --'), [])
        self.assertEqual(await db.search_messages("%%%"), [])


class MemberCountChanges(unittest.IsolatedAsyncioTestCase):
    async def test_single_query_matches_fixture(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)
        rows = await db.member_count_changes(T1)
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["oldest"], rows[0]["newest"]), (42, 45))


if __name__ == "__main__":
    unittest.main()
