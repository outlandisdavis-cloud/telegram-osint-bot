"""Connections text and /viz HTML for investigation identifier links."""
import unittest

import tests.helpers  # noqa: F401
from db import Database
from handlers.investigate import cmd_case, cmd_viz
from services.report import save_case
from services.viz import empty_viz_help, format_connections, graph_for_case, render_html
from tests.test_investigate_flow import FakeMessage
from types import SimpleNamespace


class ConnectionsAndViz(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.db = Database(":memory:")
        await self.db.init()

    async def asyncTearDown(self) -> None:
        await self.db.close()

    async def _linked_case(self) -> int:
        findings = {
            "github_profile": "outlandisdavis-cloud",
            "emails": ["owner@example.com"],
            "linked_handles": ["samplelead"],
            "profiles": [{"site": "GitHub", "url": "https://github.com/outlandisdavis-cloud"}],
        }
        case_id, edges, _digest = await save_case(
            self.db, 1, "johnlandisdavis", "username", "report body", findings
        )
        self.assertGreater(edges, 0)
        return case_id

    async def test_connections_text_for_linked_case(self) -> None:
        case_id = await self._linked_case()
        row = await self.db.investigation_get(case_id)
        text = format_connections(await graph_for_case(self.db, row), case_id=case_id)
        self.assertIn("Connections", text)
        self.assertIn("johnlandisdavis", text)
        self.assertIn("outlandisdavis-cloud", text)
        self.assertIn("github", text)
        self.assertIn("%", text)
        self.assertIn(f"case #{case_id}", text)
        self.assertIn("unverified", text)

        message = FakeMessage()
        await self.db.set_purpose(1, "reviewing my own public identifiers")
        await cmd_case(message, SimpleNamespace(args=str(case_id)), self.db)
        self.assertTrue(message.answers)
        self.assertIn("Connections", message.answers[0])
        self.assertIn(f"/viz {case_id}", message.answers[0])

    async def test_empty_case_connections_and_viz_help(self) -> None:
        case_id = await self.db.investigation_add(1, "nolinks", "username", "empty report")
        row = await self.db.investigation_get(case_id)
        text = format_connections(await graph_for_case(self.db, row), case_id=case_id)
        self.assertTrue(text == "" or "No identifier links" in text)

        await self.db.set_purpose(1, "reviewing my own public identifiers")
        message = FakeMessage()
        message.answer_document = _missing_document
        await cmd_viz(message, SimpleNamespace(args="nolinks"), self.db)
        self.assertTrue(message.answers)
        self.assertIn("/investigate", message.answers[0])
        self.assertIn("nolinks", message.answers[0])
        self.assertIn("/investigate", empty_viz_help("nolinks"))

    async def test_viz_html_contains_nodes_and_no_external_urls(self) -> None:
        case_id = await self._linked_case()
        row = await self.db.investigation_get(case_id)
        html = render_html(
            await graph_for_case(self.db, row),
            title="Connections · username johnlandisdavis",
            case_id=case_id,
        )
        self.assertIn("johnlandisdavis", html)
        self.assertIn("outlandisdavis-cloud", html)
        self.assertIn("github", html)
        self.assertIn("<svg", html)
        self.assertNotIn("https://cdn", html)
        self.assertNotIn("http://", html)
        self.assertNotIn("<script", html)
        # Profile URLs may appear as node labels; they must not be fetched.
        self.assertNotIn("src=", html)
        self.assertNotIn("@import", html)

        await self.db.set_purpose(1, "reviewing my own public identifiers")
        message = FakeMessage()
        docs: list[tuple[str, str]] = []

        async def capture(document, caption=None, **_):
            docs.append((document.filename, document.data.decode("utf-8")))
            message.answers.append(caption or "")

        message.answer_document = capture
        await cmd_viz(message, SimpleNamespace(args=str(case_id)), self.db)
        self.assertEqual(len(docs), 1)
        self.assertTrue(docs[0][0].endswith(".html"))
        self.assertIn("johnlandisdavis", docs[0][1])
        self.assertNotIn("<script", docs[0][1])


async def _missing_document(*_args, **_kwargs):
    raise AssertionError("empty viz should not send a file")


if __name__ == "__main__":
    unittest.main()
