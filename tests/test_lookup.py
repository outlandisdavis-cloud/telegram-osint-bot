"""Tests for the live-lookup layer: arg parsing, ID conversion, t.me parsing,
entity ingestion — all offline (no Telegram, no network)."""
import sqlite3
import unittest
from types import SimpleNamespace

from services import web_preview
from services.mtproto import bot_api_id, ingest_chat, ingest_user
from tests.helpers import make_fixture_db
from utils.parse import parse_lookup_arg


class ParseLookupArg(unittest.TestCase):
    def test_usernames(self) -> None:
        self.assertEqual(parse_lookup_arg("@durov"), ("username", "durov"))
        self.assertEqual(parse_lookup_arg("durov"), ("username", "durov"))
        self.assertEqual(parse_lookup_arg("t.me/durov"), ("username", "durov"))
        self.assertEqual(
            parse_lookup_arg("https://t.me/some_channel/12"), ("username", "some_channel")
        )
        self.assertEqual(parse_lookup_arg("telegram.me/abcd"), ("username", "abcd"))
        # extra words around the handle are tolerated
        self.assertEqual(parse_lookup_arg("@durov please"), ("username", "durov"))

    def test_phones(self) -> None:
        self.assertEqual(parse_lookup_arg("+15551234567"), ("phone", "+15551234567"))
        self.assertEqual(parse_lookup_arg("15551234567"), ("phone", "+15551234567"))
        self.assertEqual(
            parse_lookup_arg("+1 (555) 123-4567"), ("phone", "+15551234567")
        )

    def test_rejections(self) -> None:
        self.assertIsNone(parse_lookup_arg(None))
        self.assertIsNone(parse_lookup_arg(""))
        self.assertIsNone(parse_lookup_arg("t.me/joinchat/AbCdEf"))
        self.assertIsNone(parse_lookup_arg("https://t.me/c/1234567890/2"))
        self.assertIsNone(parse_lookup_arg("12345"))  # too short for a phone
        self.assertIsNone(parse_lookup_arg("!!"))


class BotApiId(unittest.TestCase):
    def test_channel_and_supergroup(self) -> None:
        channel = SimpleNamespace(id=1234567890, broadcast=True, megagroup=False)
        self.assertEqual(bot_api_id(channel), -1001234567890)
        mega = SimpleNamespace(id=1234567890, broadcast=False, megagroup=True)
        self.assertEqual(bot_api_id(mega), -1001234567890)

    def test_basic_group_and_user(self) -> None:
        chat = SimpleNamespace(id=777, title="G")
        self.assertEqual(bot_api_id(chat), -777)
        user = SimpleNamespace(id=555, first_name="A")
        self.assertEqual(bot_api_id(user), 555)


class TmePreviewParser(unittest.TestCase):
    HTML = """
    <html><body class="tgme tgme_page tgme_page_channel">
    <div class="tgme_page_title">Neural Market</div>
    <div class="tgme_page_description">Daily AI market news</div>
    <div class="tgme_page_extra">12,345 subscribers</div>
    <meta property="og:image" content="https://cdn4.telesco.pe/photo.jpg">
    </body></html>
    """

    def test_parse_full(self) -> None:
        d = web_preview.parse_tme(self.HTML)
        self.assertIsNotNone(d)
        self.assertEqual(d["title"], "Neural Market")
        self.assertEqual(d["kind"], "channel")
        self.assertEqual(d["description"], "Daily AI market news")
        self.assertEqual(d["extra"], "12,345 subscribers")
        self.assertEqual(d["image"], "https://cdn4.telesco.pe/photo.jpg")

    def test_parse_absent(self) -> None:
        self.assertIsNone(web_preview.parse_tme("<html><body>404</body></html>"))


class EntityIngestion(unittest.IsolatedAsyncioTestCase):
    async def test_ingest_user_and_chat(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)

        user = SimpleNamespace(
            id=42,
            first_name="Ada",
            last_name="Lovelace",
            username="ada",
            bot=False,
            premium=True,
            phone="+15550000000",
            deleted=False,
        )
        await ingest_user(db, user)
        row = await db.get_user(42)
        self.assertEqual(row["first_name"], "Ada")
        self.assertEqual(row["username"], "ada")
        self.assertEqual(row["phone"], "+15550000000")
        self.assertEqual(row["is_premium"], 1)

        channel = SimpleNamespace(
            id=987654,
            title="External Chan",
            username="extchan",
            broadcast=True,
            megagroup=False,
        )
        ch_id = await ingest_chat(db, channel)
        self.assertEqual(ch_id, -100987654)
        ch_row = await db.get_chat(ch_id)
        self.assertEqual(ch_row["title"], "External Chan")
        # externally discovered: the bot itself is NOT a member
        self.assertEqual(ch_row["bot_in_chat"], 0)

        # a sighting against the external chat flows into cross-referencing
        first, _ = await db.record_sighting(ch_id, 42, status="member")
        self.assertTrue(first)
        common = await db.common_chats(1, 42)
        # no overlap yet: user 1 is only in fixture chats, 42 only external
        self.assertEqual(common, [])

    async def test_deleted_account_ingest(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)

        ghost = SimpleNamespace(id=999, deleted=True, first_name=None, username=None)
        await ingest_user(db, ghost)
        row = await db.get_user(999)
        self.assertEqual(row["first_name"], "Deleted Account")


if __name__ == "__main__":
    unittest.main()
