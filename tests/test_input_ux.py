"""Input normalization and user-facing lookup explanations."""
import unittest

from utils.parse import clean_username, explain_lookup_input, parse_lookup_arg


class UsernameNormalization(unittest.TestCase):
    def test_punctuation_around_handles_is_tolerated(self) -> None:
        for raw in ("@durov,", "@durov.", "@durov!", "durov,", "<@durov>"):
            parsed = parse_lookup_arg(raw)
            self.assertEqual(parsed, ("username", "durov"), raw)

    def test_invalid_handles_are_rejected(self) -> None:
        for raw in ("@a!", "@bad,name", "!!"):
            self.assertIsNone(parse_lookup_arg(raw), raw)

    def test_clean_username(self) -> None:
        self.assertEqual(clean_username("@durov,"), "durov")
        self.assertEqual(clean_username("durov"), "durov")
        self.assertEqual(clean_username("@a!"), "a")


class LookupExplanations(unittest.TestCase):
    def test_full_name_gets_specific_explanation(self) -> None:
        text = explain_lookup_input("John Landis Davis")
        self.assertIn("Full names aren't searchable", text)
        self.assertIn("/ddg", text)

    def test_invalid_handle_gets_specific_explanation(self) -> None:
        text = explain_lookup_input("@bad,name")
        self.assertIn("isn't a valid Telegram username", text)

    def test_non_telegram_link_points_to_domain_command(self) -> None:
        text = explain_lookup_input("https://example.com/foo")
        self.assertIn("/domain", text)

    def test_valid_inputs_have_no_explanation(self) -> None:
        self.assertIsNone(explain_lookup_input("@durov,"))
        self.assertIsNone(explain_lookup_input("+15551234567"))
        self.assertIsNone(explain_lookup_input(""))


if __name__ == "__main__":
    unittest.main()
