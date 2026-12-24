"""User-visible investigation reports, failure messages, and persistence.

All third-party calls are mocked. Nothing in this file hits the network.
"""
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import tests.helpers  # noqa: F401
from db import Database
from handlers.intel import cmd_timeline
from services.contact_intel import check_hibp
from services.investigate import Target, build_report, collect_email
from services.outcome import Outcome
from services.report import format_hibp, format_sources, save_case
from services.tooling import ToolError, run_maigret, run_sherlock
from services.web_intel import check_abuseipdb, check_virustotal


class FakeMessage:
    def __init__(self, user_id: int = 1):
        self.from_user = SimpleNamespace(id=user_id)
        self.reply_to_message = None
        self.answers: list[str] = []

    async def answer(self, text, **kwargs):
        self.answers.append(text)


def _github_profile(**extra):
    data = {
        "login": "octocat",
        "name": "The Octocat",
        "bio": "A cat",
        "company": None,
        "location": "San Francisco",
        "blog": None,
        "email": None,
        "twitter_username": None,
        "followers": 10,
        "following": 1,
        "public_repos": 2,
        "public_gists": 0,
        "created_at": "2011-01-25T18:44:36Z",
        "url": "https://github.com/octocat",
        "avatar": None,
    }
    data.update(extra)
    return data


class ReportFormatting(unittest.TestCase):
    def test_source_status_line(self) -> None:
        line = format_sources(
            [
                {"name": "Telegram", "status": "answered", "reason": ""},
                {"name": "GitHub", "status": "answered", "reason": ""},
                {"name": "HIBP", "status": "failed", "reason": "HTTP 401"},
                {"name": "Hunter", "status": "skipped", "reason": "no key"},
            ]
        )
        self.assertIn("2 answered", line)
        self.assertIn("1 failed (HIBP: HTTP 401)", line)
        self.assertIn("1 skipped (no key)", line)

    def test_hibp_timeline_flags_passwords(self) -> None:
        lines = format_hibp(
            [
                {
                    "name": "Adobe",
                    "date": "2013-10-04",
                    "data": "Email addresses, Passwords",
                    "passwords": True,
                },
                {
                    "name": "LinkedIn",
                    "date": "2012-05-05",
                    "data": "Email addresses",
                    "passwords": False,
                },
            ],
            status="answered",
            key_configured=True,
        )
        text = "\n".join(lines)
        self.assertIn("oldest first", text)
        self.assertLess(text.index("<b>LinkedIn</b>"), text.index("<b>Adobe</b>"))
        self.assertIn("Password exposure", text)
        self.assertIn("🔑 passwords", text)

    def test_hibp_failed_is_not_missing_key(self) -> None:
        lines = format_hibp(None, status="failed", reason="HTTP 401", key_configured=True)
        text = "\n".join(lines)
        self.assertIn("check failed (HTTP 401)", text)
        self.assertNotIn("not checked", text)
        self.assertNotIn("HIBP_API_KEY", text)


class UsernameInvestigation(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.db = Database(":memory:")
        await self.db.init()

    async def asyncTearDown(self) -> None:
        await self.db.close()

    async def test_username_uses_github_and_reports_sources(self) -> None:
        with (
            patch("services.investigate.live_lookup", AsyncMock(return_value=None)),
            patch(
                "services.investigate.github_intel.fetch_user",
                AsyncMock(return_value=_github_profile()),
            ),
            patch("services.investigate.aliases.check_variants", AsyncMock(return_value=[])),
            patch("services.investigate.tooling.sherlock_available", return_value=False),
            patch("services.investigate.tooling.maigret_available", return_value=False),
        ):
            report, findings = await build_report(self.db, Target("username", "johnlandisdavis"))

        self.assertIn("Key findings", report)
        self.assertIn("Sources:", report)
        self.assertIn("GitHub", report)
        self.assertIn("The Octocat", report)
        self.assertIn("no public Telegram presence", report)
        self.assertIn("skipped", report)
        self.assertEqual(findings["github_profile"], "octocat")
        self.assertFalse(findings["exists"])

    async def test_empty_username_suggests_next_steps(self) -> None:
        with (
            patch("services.investigate.live_lookup", AsyncMock(return_value=None)),
            patch("services.investigate.github_intel.fetch_user", AsyncMock(return_value=None)),
            patch("services.investigate.aliases.check_variants", AsyncMock(return_value=[])),
            patch("services.investigate.tooling.sherlock_available", return_value=False),
            patch("services.investigate.tooling.maigret_available", return_value=False),
        ):
            report, _findings = await build_report(self.db, Target("username", "nobodyhere"))

        self.assertIn("Next steps", report)
        self.assertIn("/github nobodyhere", report)
        self.assertIn("/sherlock nobodyhere", report)

    async def test_sherlock_failure_is_surfaced(self) -> None:
        with (
            patch("services.investigate.live_lookup", AsyncMock(return_value=None)),
            patch("services.investigate.github_intel.fetch_user", AsyncMock(return_value=None)),
            patch("services.investigate.aliases.check_variants", AsyncMock(return_value=[])),
            patch("services.investigate.tooling.sherlock_available", return_value=True),
            patch(
                "services.investigate.tooling.run_sherlock",
                AsyncMock(side_effect=ToolError("sherlock failed (boom)")),
            ),
            patch("services.investigate.tooling.maigret_available", return_value=False),
        ):
            report, _findings = await build_report(self.db, Target("username", "octocat"))

        self.assertIn("Sherlock: check failed", report)
        self.assertIn("failed (Sherlock:", report)


class EmailInvestigation(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.db = Database(":memory:")
        await self.db.init()

    async def asyncTearDown(self) -> None:
        await self.db.close()

    async def test_email_includes_hunter_holehe_and_breach_names(self) -> None:
        breaches = [
            {
                "name": "Adobe",
                "date": "2013-10-04",
                "data": "Email addresses, Passwords",
                "classes": ["Email addresses", "Passwords"],
                "passwords": True,
            }
        ]
        with (
            patch("services.investigate.contact_intel.fetch_gravatar", AsyncMock(return_value=None)),
            patch(
                "services.investigate.contact_intel.fetch_github",
                AsyncMock(return_value=[{"login": "octocat", "url": "https://github.com/octocat"}]),
            ),
            patch(
                "services.investigate.check_hibp",
                AsyncMock(return_value=Outcome(breaches, "answered")),
            ),
            patch("services.investigate.web_intel.fetch_dns_mx", AsyncMock(return_value=[(10, "mx.example.com")])),
            patch(
                "services.investigate.check_hunter",
                AsyncMock(
                    return_value=Outcome(
                        {
                            "result": "deliverable",
                            "score": 90,
                            "disposable": False,
                            "webmail": False,
                            "mx_records": True,
                            "smtp_check": True,
                        },
                        "answered",
                    )
                ),
            ),
            patch("services.investigate.web_intel.fetch_mail_auth", AsyncMock(return_value=None)),
            patch("services.investigate.disposable.is_disposable", AsyncMock(return_value=False)),
            patch("services.investigate.tooling.holehe_available", return_value=True),
            patch(
                "services.investigate.tooling.run_holehe",
                AsyncMock(return_value={"sites": ["Twitter.com"], "checked": 117}),
            ),
            patch("services.investigate.live_lookup", AsyncMock(return_value=None)),
            patch("services.investigate.github_intel.fetch_user", AsyncMock(return_value=None)),
            patch("config.HIBP_API_KEY", "test-key"),
            patch("config.HUNTER_IO_KEY", "test-key"),
        ):
            report, findings = await build_report(
                self.db, Target("email", "person@example.com")
            )

        self.assertIn("Key findings", report)
        self.assertIn("Hunter:", report)
        self.assertIn("deliverable", report)
        self.assertIn("Holehe", report)
        self.assertIn("Twitter.com", report)
        self.assertIn("Adobe", report)
        self.assertIn("Password exposure", report)
        self.assertEqual(findings["breach_names"], ["Adobe"])
        self.assertEqual(findings["holehe"], ["Twitter.com"])

    async def test_hibp_failure_when_key_is_set(self) -> None:
        with (
            patch("services.investigate.contact_intel.fetch_gravatar", AsyncMock(return_value=None)),
            patch("services.investigate.contact_intel.fetch_github", AsyncMock(return_value=[])),
            patch(
                "services.investigate.check_hibp",
                AsyncMock(return_value=Outcome(None, "failed", "HTTP 401")),
            ),
            patch("services.investigate.web_intel.fetch_dns_mx", AsyncMock(return_value=[])),
            patch(
                "services.investigate.check_hunter",
                AsyncMock(return_value=Outcome(None, "skipped", "no key")),
            ),
            patch("services.investigate.web_intel.fetch_mail_auth", AsyncMock(return_value=None)),
            patch("services.investigate.disposable.is_disposable", AsyncMock(return_value=False)),
            patch("services.investigate.tooling.holehe_available", return_value=False),
            patch("services.investigate.live_lookup", AsyncMock(return_value=None)),
            patch("services.investigate.github_intel.fetch_user", AsyncMock(return_value=None)),
            patch("config.HIBP_API_KEY", "test-key"),
        ):
            body, _findings, sources, _keys = await collect_email(
                "person@example.com", holehe=False
            )

        text = "\n".join(body)
        self.assertIn("check failed (HTTP 401)", text)
        self.assertNotIn("HIBP_API_KEY", text)
        hibp = next(s for s in sources if s["name"] == "HIBP")
        self.assertEqual(hibp["status"], "failed")


class PersistenceAndTimeline(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.db = Database(":memory:")
        await self.db.init()

    async def asyncTearDown(self) -> None:
        await self.db.close()

    async def test_save_case_writes_graph_links(self) -> None:
        findings = {
            "sherlock": ["GitHub"],
            "profiles": [{"site": "GitHub", "url": "https://github.com/octocat"}],
            "holehe": ["Twitter.com"],
        }
        case_id, edges, digest = await save_case(
            self.db, 1, "octocat", "username", "report", findings
        )
        self.assertGreater(case_id, 0)
        self.assertGreater(edges, 0)
        self.assertEqual(len(digest), 64)
        row = await self.db.investigation_get(case_id)
        self.assertEqual(row["target"], "octocat")
        node = await self.db.entity_get("username", "octocat")
        self.assertIsNotNone(node)

    async def test_timeline_bare_handle_and_saved_cases(self) -> None:
        await self.db.investigation_add(1, "ghosthandle", "username", "saved report")
        message = FakeMessage()
        command = SimpleNamespace(args="ghosthandle")
        await cmd_timeline(message, command, self.db)
        self.assertTrue(message.answers)
        self.assertIn("Timeline", message.answers[0])
        self.assertIn("/case", message.answers[0])

        await self.db.upsert_user(10, first_name="Zoe", username="zoe")
        known = FakeMessage()
        await cmd_timeline(known, SimpleNamespace(args="zoe"), self.db)
        self.assertTrue(known.answers)
        self.assertIn("Zoe", known.answers[0])


class KeyedProviderChecks(unittest.IsolatedAsyncioTestCase):
    async def test_hibp_no_key_vs_failed(self) -> None:
        skipped = await check_hibp("a@b.com", "")
        self.assertEqual(skipped.status, "skipped")
        self.assertEqual(skipped.reason, "no key")

        class FakeResp:
            status = 401

            async def json(self):
                return {}

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

        class FakeSession:
            def get(self, *args, **kwargs):
                return FakeResp()

        class FakeClient:
            async def __aenter__(self):
                return FakeSession()

            async def __aexit__(self, *args):
                return False

        with patch("services.contact_intel.httpc.client", return_value=FakeClient()):
            failed = await check_hibp("a@b.com", "present-key")
        self.assertEqual(failed.status, "failed")
        self.assertIn("401", failed.reason)

    async def test_virustotal_and_abuse_distinguish_missing_key(self) -> None:
        vt = await check_virustotal("example.com", "")
        abuse = await check_abuseipdb("8.8.8.8", "")
        self.assertEqual(vt.status, "skipped")
        self.assertEqual(abuse.status, "skipped")


class ToolFailures(unittest.IsolatedAsyncioTestCase):
    async def test_sherlock_nonzero_without_hits_raises(self) -> None:
        with (
            patch("services.tooling.sherlock_available", return_value=True),
            patch("services.tooling._run", AsyncMock(return_value=(2, "fatal error"))),
        ):
            with self.assertRaises(ToolError):
                await run_sherlock("octocat")

    async def test_maigret_missing_report_raises(self) -> None:
        with (
            patch("services.tooling.maigret_available", return_value=True),
            patch("services.tooling._run", AsyncMock(return_value=(1, "crashed"))),
        ):
            with self.assertRaises(ToolError) as ctx:
                await run_maigret("octocat")
        self.assertIn("no report", str(ctx.exception).lower())


if __name__ == "__main__":
    unittest.main()
