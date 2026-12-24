"""Tests for contact intelligence: phone parsing (offline), email validation,
and the pure parsers for Gravatar / GitHub / HIBP / Hunter / Numverify
responses. Hunter and Numverify fixtures are hand-written to the documented
response shapes; no network access happens in these tests."""
import unittest

import phonenumbers

from services.contact_intel import (
    parse_github,
    parse_gravatar_legacy,
    parse_gravatar_v3,
    parse_hibp,
    parse_hunter,
    parse_numverify,
    phone_intel,
    valid_email,
)


class PhoneIntel(unittest.TestCase):
    def test_valid_us_number(self) -> None:
        # 415-555-0100..0199 are the reserved-valid NANP fictional range
        info = phone_intel("+14155550123")
        self.assertTrue(info["valid"])
        self.assertEqual(info["country"], "US")
        self.assertEqual(info["e164"], "+14155550123")
        self.assertIn("San Francisco", info["geolocation"] or "")
        self.assertEqual(info["line_type"], "fixed line or mobile")

    def test_valid_uk_number(self) -> None:
        # a London landline range libphonenumber marks valid
        info = phone_intel("+442071234567")
        self.assertTrue(info["valid"])
        self.assertEqual(info["country"], "GB")

    def test_garbage_raises(self) -> None:
        with self.assertRaises(phonenumbers.NumberParseException):
            phone_intel("+999876543210999999")


class EmailValidation(unittest.TestCase):
    def test_valid(self) -> None:
        self.assertTrue(valid_email("someone@example.com"))
        self.assertTrue(valid_email("first.last+tag@sub.domain.co"))

    def test_invalid(self) -> None:
        self.assertFalse(valid_email("not-an-email"))
        self.assertFalse(valid_email("a@b"))
        self.assertFalse(valid_email("a b@c.com"))
        self.assertFalse(valid_email(""))
        self.assertFalse(valid_email(None))


class GravatarParsers(unittest.TestCase):
    def test_v3(self) -> None:
        d = parse_gravatar_v3(
            {
                "hash": "abc",
                "display_name": "Jane Doe",
                "about": "hello",
                "location": "NYC",
                "profile_url": "https://gravatar.com/jdoe",
                "avatar_url": "https://gravatar.com/avatar/abc",
            }
        )
        self.assertEqual(d["display_name"], "Jane Doe")
        self.assertEqual(d["location"], "NYC")

    def test_v3_invalid(self) -> None:
        self.assertIsNone(parse_gravatar_v3({"error": "not found"}))

    def test_legacy(self) -> None:
        d = parse_gravatar_legacy(
            {
                "entry": [
                    {
                        "hash": "abc123",
                        "displayName": "Jane",
                        "aboutMe": "bio",
                        "currentLocation": "Berlin",
                        "profileUrl": "https://gravatar.com/jane",
                    }
                ]
            }
        )
        self.assertEqual(d["display_name"], "Jane")
        self.assertIn("abc123", d["avatar_url"])

    def test_legacy_empty(self) -> None:
        self.assertIsNone(parse_gravatar_legacy({}))
        self.assertIsNone(parse_gravatar_legacy({"entry": []}))


class GitHubAndHibpParsers(unittest.TestCase):
    def test_github(self) -> None:
        found = parse_github(
            {
                "total_count": 1,
                "items": [
                    {"login": "octocat", "avatar_url": "https://.../octocat.png"}
                ],
            }
        )
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["login"], "octocat")
        self.assertEqual(found[0]["url"], "https://github.com/octocat")

        self.assertEqual(parse_github({"items": []}), [])
        self.assertEqual(parse_github({}), [])

    def test_hibp(self) -> None:
        breaches = parse_hibp(
            [
                {
                    "Name": "Adobe",
                    "BreachDate": "2013-10-04T00:00Z",
                    "DataClasses": ["Email addresses", "Password hints"],
                },
                {
                    "Name": "LinkedIn",
                    "BreachDate": "2012-05-05",
                    "DataClasses": ["Email addresses", "Passwords"],
                },
                {"Title": "SomeSite", "DataClasses": []},
            ]
        )
        self.assertEqual(breaches[0]["name"], "LinkedIn")
        self.assertEqual(breaches[1]["name"], "Adobe")
        self.assertEqual(breaches[1]["date"], "2013-10-04")
        self.assertIn("Email addresses", breaches[1]["data"])
        self.assertTrue(breaches[0]["passwords"])
        self.assertFalse(breaches[1]["passwords"])
        self.assertEqual(breaches[2]["name"], "SomeSite")

        self.assertEqual(parse_hibp([]), [])


class HunterParser(unittest.TestCase):
    def test_deliverable(self) -> None:
        d = parse_hunter(
            {
                "data": {
                    "result": "deliverable",
                    "score": 91,
                    "disposable": False,
                    "webmail": False,
                    "mx_records": True,
                    "smtp_check": True,
                }
            }
        )
        self.assertEqual(d["result"], "deliverable")
        self.assertEqual(d["score"], 91)
        self.assertFalse(d["disposable"])
        self.assertTrue(d["mx_records"])

    def test_risky_disposable(self) -> None:
        d = parse_hunter(
            {"data": {"result": "risky", "score": 30, "disposable": True, "webmail": False}}
        )
        self.assertEqual(d["result"], "risky")
        self.assertTrue(d["disposable"])
        self.assertFalse(d["webmail"])

    def test_invalid(self) -> None:
        self.assertIsNone(parse_hunter({"errors": [{"id": "invalid_email"}]}))
        self.assertIsNone(parse_hunter({}))
        self.assertIsNone(parse_hunter(None))


class NumverifyParser(unittest.TestCase):
    def test_valid(self) -> None:
        d = parse_numverify(
            {
                "valid": True,
                "number": "14155550123",
                "country_code": "US",
                "country_name": "United States of America",
                "location": "California",
                "carrier": "AT&T",
                "line_type": "mobile",
            }
        )
        self.assertTrue(d["valid"])
        self.assertEqual(d["carrier"], "AT&T")
        self.assertEqual(d["line_type"], "mobile")
        self.assertEqual(d["country_name"], "United States of America")

    def test_empty_fields_become_none(self) -> None:
        d = parse_numverify({"valid": False, "carrier": "", "line_type": None})
        self.assertFalse(d["valid"])
        self.assertIsNone(d["carrier"])
        self.assertIsNone(d["line_type"])

    def test_error(self) -> None:
        self.assertIsNone(
            parse_numverify(
                {"success": False, "error": {"code": 101, "type": "invalid_access_key"}}
            )
        )
        self.assertIsNone(parse_numverify({}))
        self.assertIsNone(parse_numverify(None))


if __name__ == "__main__":
    unittest.main()
