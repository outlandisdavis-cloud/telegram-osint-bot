"""Import-level smoke tests: every module loads, wiring is consistent.

Env vars are set in tests.helpers, which MUST be imported first.
"""
import unittest

import tests.helpers  # noqa: F401  (sets env before project imports)


class Imports(unittest.TestCase):
    def test_all_modules_import(self) -> None:
        import config
        import db
        import handlers
        import main
        import services.viz
        import utils.resolve

        self.assertIsNotNone(config.BOT_TOKEN)
        self.assertIsNotNone(handlers.routers)
        self.assertIsNotNone(main.main)
        self.assertIsNotNone(services.viz.render_html)
        self.assertIsNotNone(utils.resolve.resolve_target)
        self.assertIsNotNone(db.Database)

    def test_router_registry(self) -> None:
        from handlers import apply_access_control, routers

        apply_access_control()  # must not raise in either access mode
        self.assertEqual(len(routers), 11)

        # fallback router must be last (catch-all), basic first
        self.assertEqual(routers[-1].name, "fallback")
        self.assertEqual(routers[0].name, "basic")

        names = {r.name for r in routers}
        self.assertEqual(
            names,
            {
                "basic", "whois", "intel",
                "lookup", "contacts", "webintel", "tools", "governance", "investigate",
                "recheck", "fallback",
            },
        )

    def test_bot_command_menu_covers_new_commands(self) -> None:
        from main import COMMANDS

        commands = {c.command for c in COMMANDS}
        for expected in (
            "search", "lookup", "phone", "email", "ip", "domain", "btc", "eth",
            "bin", "ddg", "keys", "sherlock", "harvest", "viz", "investigate",
        ):
            self.assertIn(expected, commands)

    def test_optional_api_keys_catalog_is_consistent(self) -> None:
        import config

        for entry in config.OPTIONAL_API_KEYS:
            self.assertTrue(entry["env"], "env name missing")
            self.assertTrue(entry["label"], "label missing")
            self.assertTrue(entry["url"].startswith("https://"), entry["env"])
            # the env attribute must actually exist on the config module
            self.assertTrue(hasattr(config, entry["env"]))
            self.assertIsInstance(getattr(config, entry["env"]), str)

        # the seven documented keys are all catalogued
        catalogued = {e["env"] for e in config.OPTIONAL_API_KEYS}
        self.assertEqual(
            catalogued,
            {
                "HIBP_API_KEY", "ABUSEIPDB_API_KEY", "VIRUSTOTAL_API_KEY",
                "ETHERSCAN_API_KEY", "SHODAN_API_KEY", "HUNTER_IO_KEY",
                "NUMVERIFY_API_KEY",
            },
        )


if __name__ == "__main__":
    unittest.main()
