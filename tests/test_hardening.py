"""Registry drift guard, investigation classification, graph export, and
re-check diffing, plus the case and watch-list database operations."""
import pathlib
import unittest

from handlers.basic import HELP_TEXT
from handlers.registry import COMMAND_SPECS, menu
from services.investigate import classify
from services.graph import build_graph, export_gexf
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


class Graph(unittest.IsolatedAsyncioTestCase):
    async def test_graph_from_fixture(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)
        data, nodes, edges = await export_gexf(db)
        self.assertGreater(edges, 0)
        self.assertEqual(nodes, 5)  # 3 users + 2 chats
        self.assertTrue(data.startswith(b"<?xml") or b"<gexf" in data)

    def test_build_graph_labels_and_kinds(self) -> None:
        rows = [
            {
                "user_id": 1, "chat_id": -100, "status": "member", "msg_count": 4,
                "first_name": "Ann", "last_name": None, "username": "ann",
                "chat_title": "Group", "chat_username": None, "chat_type": "supergroup",
            }
        ]
        g = build_graph(rows)
        self.assertEqual(g.nodes["user:1"]["label"], "Ann (@ann)")
        self.assertEqual(g.nodes["chat:-100"]["kind"], "supergroup")
        self.assertEqual(g.edges["user:1", "chat:-100"]["msgs"], 4)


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
