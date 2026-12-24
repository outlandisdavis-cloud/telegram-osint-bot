"""Registry drift guard, investigation classification, and
re-check diffing, plus the case and watch-list database operations."""
import pathlib
import unittest

from handlers.basic import HELP_TEXT, START_TEXT
from handlers.registry import COMMAND_SPECS, menu
from services.investigate import classify
from services.recheck import diff_sites
from tests.helpers import make_fixture_db

HANDLERS_DIR = pathlib.Path(__file__).resolve().parent.parent / "handlers"


class Registry(unittest.TestCase):
    def test_every_registered_command_has_a_handler(self) -> None:
        source = "\n".join(p.read_text(encoding="utf-8") for p in HANDLERS_DIR.glob("*.py"))
        for name, _desc in COMMAND_SPECS:
            self.assertIn(f'Command("{name}")', source, f"no handler for /{name}")

    def test_every_handler_is_registered_and_in_help(self) -> None:
        import re

        source = "\n".join(p.read_text(encoding="utf-8") for p in HANDLERS_DIR.glob("*.py"))
        handlers = set(re.findall(r'Command\("([a-z]+)"\)', source))
        registered = {name for name, _ in COMMAND_SPECS}
        self.assertEqual(handlers - registered, set(), "handlers missing from registry")
        for name in handlers:
            self.assertIn(f"/{name}", HELP_TEXT, f"/{name} missing from /help")

    def test_every_registered_command_is_in_help(self) -> None:
        for name, _desc in COMMAND_SPECS:
            self.assertIn(f"/{name}", HELP_TEXT, f"/{name} missing from /help")

    def test_menu_matches_registry_and_names_are_unique(self) -> None:
        names = [name for name, _ in COMMAND_SPECS]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual([c.command for c in menu()], names)

    def test_removed_surveillance_commands_are_absent_from_help_and_menu(self) -> None:
        removed = (
            "scan", "groups", "common", "overlap", "graph",
            "similar", "watch", "unwatch", "watches", "digest", "chatinfo",
            "connectors", "export", "active", "stats",
        )
        registered = {name for name, _ in COMMAND_SPECS}
        menu_names = {c.command for c in menu()}
        for name in removed:
            self.assertNotIn(name, registered, f"/{name} is still registered")
            self.assertNotIn(name, menu_names, f"/{name} is still in the Telegram menu")
            self.assertNotIn(f"/{name}", HELP_TEXT, f"/{name} is still listed in /help")
            self.assertNotIn(f"/{name}", START_TEXT, f"/{name} is still listed in /start")
        kept = (
            "investigate", "case", "cases", "pivot", "timeline", "purpose",
            "email", "holehe", "sherlock", "maigret", "aliases", "github",
            "lookup", "whois", "phone", "ip", "domain", "dns", "eth", "btc",
            "harvest", "ddg", "search", "sources", "keys", "jobs", "cancel",
            "help", "start", "id", "forget", "audit", "viz",
        )
        for name in kept:
            self.assertIn(name, registered, f"/{name} missing from registry")
            self.assertIn(name, menu_names, f"/{name} missing from the Telegram menu")
            self.assertIn(f"/{name}", HELP_TEXT, f"/{name} missing from /help")


class Classify(unittest.TestCase):
    def test_detects_each_target_type(self) -> None:
        cases = {
            "someone@example.com": "email",
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa": "btc",
            "0x" + "ab" * 20: "eth",
            "8.8.8.8": "ip",
            "+15551234567": "phone",
            "@durov": "username",
            "johnlandisdavis": "username",
            "example.com": "domain",
        }
        for raw, kind in cases.items():
            target = classify(raw)
            self.assertIsNotNone(target, raw)
            self.assertEqual(target.kind, kind, raw)

    def test_unclassifiable_input(self) -> None:
        self.assertIsNone(classify(""))
        self.assertIsNone(classify("!!!"))


class Recheck(unittest.TestCase):
    def test_diff_reports_added_and_removed(self) -> None:
        added, removed = diff_sites(["github", "vk"], ["github", "telegram"])
        self.assertEqual(added, ["telegram"])
        self.assertEqual(removed, ["vk"])

    def test_no_change(self) -> None:
        self.assertEqual(diff_sites(["a", "b"], ["b", "a"]), ([], []))


class CasesAndWatches(unittest.IsolatedAsyncioTestCase):
    async def test_investigation_roundtrip(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)
        case_id = await db.investigation_add(7, "@durov", "username", "<b>report</b>")
        row = await db.investigation_get(case_id)
        self.assertEqual(row["target"], "@durov")
        self.assertEqual(row["actor_id"], 7)
        recent = await db.investigations_recent(7)
        self.assertEqual([r["id"] for r in recent], [case_id])
        self.assertEqual(await db.investigations_recent(8), [])

    async def test_recheck_add_is_idempotent_and_capped_by_caller(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)
        self.assertTrue(await db.recheck_add(7, -100, "SomeUser"))
        self.assertFalse(await db.recheck_add(7, -100, "someuser"))
        rows = await db.recheck_list(7)
        self.assertEqual(rows[0]["username"], "someuser")
        await db.recheck_update(rows[0]["id"], ["github", "vk"])
        self.assertIsNotNone((await db.recheck_list(7))[0]["last_run_ts"])
        self.assertTrue(await db.recheck_remove(7, "SOMEUSER"))


if __name__ == "__main__":
    unittest.main()
