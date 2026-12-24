"""Tests for the external-tool wrappers: output parsers only, no subprocess.

Fixtures are captured from real sherlock 0.16.2 and theHarvester 5.0.0 runs
(2026-12-03), including their banners and promo lines that must NOT match.
"""
import unittest

from services.tooling import (
    HARVESTER_DEFAULT_SOURCES,
    extract_maigret_leads,
    parse_harvester,
    parse_holehe,
    parse_maigret_report,
    parse_sherlock,
)

SHERLOCK_SAMPLE = """[*] Checking username durov on:

[+] 7Cups: https://www.7cups.com/@durov
[+] 9GAG: https://www.9gag.com/u/durov
[+] GitHub: https://www.github.com/durov
[+] Telegram: https://t.me/durov
Error: Desired sites not found: 'reddit'.

[*] Search completed with 101 results

Go deeper than a username. Explore public profiles and export your findings.
Try OSINTSearch: ]8;;https://osintsearch.org/go/sherlock\\https://osintsearch.org]8;;\\
exit: 0
"""

HARVESTER_SAMPLE = """*******************************************************************
*  _   _                                            _             *
* | |_| |__   ___    /\\  /\\__ _ _ ____   _____  ___| |_ ___ _ __  *
*******************************************************************
[*] Activity: P0 passive collection

[*] Target: example.com

[*] Source workers: requested=3; effective=1.
[*] Searching Crtsh.

[*] No IPs found.

[*] No emails found.

[*] No people found.

[*] Hosts found: 2
---------------------
emudhra-lab.example.com
www.example.com

[*] Searching another thing.
"""


class SherlockParser(unittest.TestCase):
    def test_found_and_count(self) -> None:
        result = parse_sherlock(SHERLOCK_SAMPLE)
        found = result["found"]
        self.assertEqual(len(found), 4)
        self.assertEqual(found[0], ("7Cups", "https://www.7cups.com/@durov"))
        self.assertEqual(found[2], ("GitHub", "https://www.github.com/durov"))
        self.assertEqual(result["reported_count"], 101)

    def test_empty(self) -> None:
        result = parse_sherlock("[*] Checking username x on:\n\n[*] Search completed with 0 results")
        self.assertEqual(result["found"], [])
        self.assertEqual(result["reported_count"], 0)


class HarvesterParser(unittest.TestCase):
    def test_sections(self) -> None:
        sections = parse_harvester(HARVESTER_SAMPLE)
        self.assertEqual(sections.get("ips"), [])
        self.assertEqual(sections.get("emails"), [])
        self.assertEqual(sections.get("people"), [])
        self.assertEqual(
            sections.get("hosts"),
            ["emudhra-lab.example.com", "www.example.com"],
        )
        # banner lines must not leak into any section
        joined = " ".join(i for items in sections.values() for i in items)
        self.assertNotIn("Coded by", joined)
        self.assertNotIn("P0 passive", joined)

    def test_default_sources_are_keyless(self) -> None:
        self.assertIn("crtsh", HARVESTER_DEFAULT_SOURCES)
        for banned in ("censys", "shodan", "securitytrails", "hunter"):
            self.assertNotIn(banned, HARVESTER_DEFAULT_SOURCES)


class HoleheParser(unittest.TestCase):
    def test_positive_sites_and_count(self) -> None:
        output = """
**********************
   test@example.com
**********************
[+] Email used, [-] Email not used, [x] Rate limit
[+] Twitter.com
[+] GitHub.com
[+] Twitter.com
117 websites checked in 1.57 seconds
"""
        result = parse_holehe(output)
        self.assertEqual(result["sites"], ["Twitter.com", "GitHub.com"])
        self.assertEqual(result["checked"], 117)

    def test_no_hits(self) -> None:
        self.assertEqual(parse_holehe("[+] Email used, [-] Email not used\n117 websites checked")["sites"], [])


class MaigretParser(unittest.TestCase):
    def test_claimed_only(self) -> None:
        report = {
            "GitHub": {
                "status": {
                    "site_name": "GitHub",
                    "url": "https://github.com/octocat",
                    "status": "Claimed",
                    "ids": {
                        "fullname": "The Octocat",
                        "location": "San Francisco",
                        "twitter_username": "octocat",
                    },
                }
            },
            "SoundCloud": {
                "status": {
                    "site_name": "SoundCloud",
                    "url": "https://soundcloud.com/octocat",
                    "status": "Claimed",
                    "ids": {},
                }
            },
            "Nope": {
                "status": {
                    "site_name": "Nope",
                    "url": "https://nope.example/octocat",
                    "status": "Available",
                }
            },
        }
        found = parse_maigret_report(report)
        self.assertEqual(len(found), 2)
        self.assertEqual(found[0]["site"], "GitHub")
        self.assertEqual(found[1]["url"], "https://soundcloud.com/octocat")
        leads = extract_maigret_leads(found)
        self.assertEqual(leads["names"], ["The Octocat"])
        self.assertEqual(leads["locations"], ["San Francisco"])
        self.assertEqual(leads["handles"], ["octocat"])

    def test_bad_shapes(self) -> None:
        self.assertEqual(parse_maigret_report(None), [])
        self.assertEqual(parse_maigret_report([]), [])
        self.assertEqual(parse_maigret_report({"x": {"status": {}}}), [])


if __name__ == "__main__":
    unittest.main()
