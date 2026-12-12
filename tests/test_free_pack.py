"""Free/keyless additions: GitHub profiles, general DNS records, disposable
email detection and CoinGecko prices. All fixtures are offline; several are
copied from live probe responses (2026-12-08)."""
import unittest

from services import dns_intel, disposable, github_intel, prices


class GitHubParsing(unittest.TestCase):
    def test_user(self) -> None:
        user = github_intel.parse_user(
            {
                "login": "octocat",
                "name": "The Octocat",
                "bio": "A cat",
                "company": "@github",
                "location": "San Francisco",
                "followers": 100,
                "following": 20,
                "public_repos": 9,
                "public_gists": 2,
                "created_at": "2011-01-25T18:44:36Z",
                "html_url": "https://github.com/octocat",
            }
        )
        self.assertEqual(user["login"], "octocat")
        self.assertEqual(user["public_repos"], 9)
        self.assertEqual(user["created_at"][:10], "2011-01-25")
        self.assertIsNone(github_intel.parse_user({"message": "Not Found"}))

    def test_repos_and_events(self) -> None:
        repos = github_intel.parse_repos(
            [
                {
                    "name": "Spoon-Knife",
                    "full_name": "octocat/Spoon-Knife",
                    "description": "Demo",
                    "language": "Python",
                    "stargazers_count": 42,
                    "fork": True,
                    "html_url": "https://github.com/octocat/Spoon-Knife",
                }
            ]
        )
        self.assertEqual(repos[0]["stars"], 42)
        self.assertTrue(repos[0]["fork"])

        events = github_intel.parse_events(
            [
                {
                    "type": "PushEvent",
                    "repo": {"name": "octocat/Spoon-Knife"},
                    "payload": {"commits": [{}, {}]},
                    "created_at": "2026-12-01T00:00:00Z",
                },
                {
                    "type": "WatchEvent",
                    "repo": {"name": "octocat/Other"},
                    "created_at": "2026-12-02T00:00:00Z",
                },
            ]
        )
        self.assertEqual(events[0]["action"], "pushed 2 commit(s)")
        self.assertEqual(events[1]["action"], "starred")


class DnsAndDisposable(unittest.TestCase):
    def test_parse_records(self) -> None:
        response = {
            "Answer": [
                {"name": "example.com", "type": 1, "data": "93.184.215.14"},
                {"name": "example.com", "type": 1, "data": ""},
                "not-a-dict",
            ]
        }
        self.assertEqual(dns_intel.parse_records(response), ["93.184.215.14"])
        self.assertEqual(dns_intel.parse_records(None), [])
        self.assertEqual(dns_intel.parse_records({}), [])

    def test_blocklist_and_providers(self) -> None:
        blocklist = "# comment\nmailinator.com\n\nTempMail.com \n"
        domains = disposable.parse_blocklist(blocklist)
        self.assertEqual(domains, {"mailinator.com", "tempmail.com"})
        self.assertTrue(disposable.is_free_provider("GMAIL.com"))
        self.assertFalse(disposable.is_free_provider("example.org"))


class Prices(unittest.TestCase):
    def test_parse_and_format(self) -> None:
        data = prices.parse_prices({"bitcoin": {"usd": 47723}, "ethereum": {"usd": 1452.55}})
        self.assertEqual(data["bitcoin"], 47723.0)
        self.assertEqual(prices.format_usd(2.0, data["bitcoin"]), "$95,446.00")
        self.assertEqual(prices.format_usd(0.001, data["ethereum"]), "$1.45")
        self.assertIsNone(prices.format_usd(1.0, None))


if __name__ == "__main__":
    unittest.main()
