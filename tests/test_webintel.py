"""Tests for web intelligence: input validators and pure parsers.

Fixture provenance is mixed and matters:
  - captured from live probes (2026-12-03): ipwho.is, CDX/Wayback, urlscan,
    blockchain.info, the public Ethereum RPC, binlist, DuckDuckGo
  - hand-written to the documented response shape, NOT yet seen live:
    AbuseIPDB, VirusTotal, Etherscan, Shodan host API
No network access happens in these tests.
"""
import unittest

from services import web_intel as wi


class Validators(unittest.TestCase):
    def test_is_ip(self) -> None:
        self.assertTrue(wi.is_ip("8.8.8.8"))
        self.assertTrue(wi.is_ip("2606:4700::1111"))
        self.assertFalse(wi.is_ip("example.com"))
        self.assertFalse(wi.is_ip(""))

    def test_extract_domain(self) -> None:
        self.assertEqual(wi.extract_domain("example.com"), "example.com")
        self.assertEqual(wi.extract_domain("https://a.b.com/path?x=1"), "a.b.com")
        self.assertEqual(wi.extract_domain("http://sub.example.co.uk:8080/x"), "sub.example.co.uk")
        self.assertEqual(wi.extract_domain("user@host.org"), "host.org")
        self.assertIsNone(wi.extract_domain("not a domain"))
        self.assertIsNone(wi.extract_domain("https://"))
        self.assertIsNone(wi.extract_domain(""))

    def test_crypto_and_bin_regexes(self) -> None:
        self.assertTrue(wi.BTC_RE.match("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"))
        self.assertTrue(wi.BTC_RE.match("bc1qar0srrr7xfkvy5l643lydnw9re59gtzz"))
        self.assertFalse(wi.BTC_RE.match("2notvalid0000000000000000000000000"))
        self.assertFalse(wi.BTC_RE.match("1tooshort"))

        self.assertTrue(wi.ETH_RE.match("0x" + "ab" * 20))
        self.assertFalse(wi.ETH_RE.match("0x123"))
        self.assertFalse(wi.ETH_RE.match("d8da6bf26964af9d7eed9e03e5341d47dab7ede0"))  # no 0x

        self.assertTrue(wi.BIN_RE.match("457173"))
        self.assertTrue(wi.BIN_RE.match("45717388"))
        self.assertFalse(wi.BIN_RE.match("4571"))
        self.assertFalse(wi.BIN_RE.match("4571ab"))

    def test_fmt_cdx_ts(self) -> None:
        self.assertEqual(wi.fmt_cdx_ts("20020120142510"), "2002-01-20 14:25")
        self.assertEqual(wi.fmt_cdx_ts("20020120"), "2002-01-20")
        self.assertEqual(wi.fmt_cdx_ts(""), "?")


class Parsers(unittest.TestCase):
    def test_parse_ipwho(self) -> None:
        d = wi.parse_ipwho(
            {
                "ip": "8.8.8.8",
                "success": True,
                "type": "IPv4",
                "country": "United States",
                "region": "California",
                "city": "San Jose",
                "postal": "95025",
                "latitude": 37.3,
                "longitude": -121.8,
                "flag": {"emoji": "🇺🇸"},
                "connection": {"asn": 15169, "org": "Google LLC", "isp": "Google"},
                "timezone": {"id": "America/Los_Angeles"},
            }
        )
        self.assertEqual(d["country"], "United States")
        self.assertEqual(d["asn"], 15169)
        self.assertEqual(d["timezone"], "America/Los_Angeles")
        self.assertIsNone(wi.parse_ipwho({"success": False}))
        self.assertIsNone(wi.parse_ipwho(None))

    def test_parse_cdx(self) -> None:
        rows = [["timestamp"], ["20020120142510"], ["20020328012821"]]
        self.assertEqual(wi.parse_cdx(rows), "20020120142510")
        self.assertEqual(wi.parse_cdx([["timestamp"]]), None)
        self.assertIsNone(wi.parse_cdx([]))
        self.assertIsNone(wi.parse_cdx(None))

    def test_parse_urlscan(self) -> None:
        d = wi.parse_urlscan(
            {
                "total": 42,
                "results": [
                    {
                        "task": {"time": "2026-12-03T04:31:32.623Z"},
                        "page": {"url": "github.com/enterprises/mnit/sso"},
                    }
                ],
            }
        )
        self.assertEqual(d["total"], 42)
        self.assertEqual(d["latest_page"], "github.com/enterprises/mnit/sso")
        self.assertIsNone(wi.parse_urlscan({"nope": 1}))

    def test_parse_virustotal(self) -> None:
        d = wi.parse_virustotal(
            {
                "data": {
                    "attributes": {
                        "reputation": 120,
                        "last_analysis_stats": {
                            "harmless": 80,
                            "malicious": 2,
                            "suspicious": 1,
                        },
                    }
                }
            }
        )
        self.assertEqual(d["malicious"], 2)
        self.assertEqual(d["harmless"], 80)
        self.assertIsNone(wi.parse_virustotal({"data": {}}))

    def test_parse_btcinfo(self) -> None:
        d = wi.parse_btcinfo(
            {
                "address": "1A1zP...",
                "n_tx": 67640,
                "total_received": 10773288423,
                "total_sent": 0,
                "final_balance": 10773288423,
            }
        )
        self.assertEqual(d["n_tx"], 67640)
        self.assertEqual(d["final_balance"], 10773288423)
        self.assertIsNone(wi.parse_btcinfo({"error": "x"}))

    def test_parse_eth_rpc(self) -> None:
        d = wi.parse_eth_rpc(
            [
                {"jsonrpc": "2.0", "id": 1, "result": "0x1bc16d674ec80000"},
                {"jsonrpc": "2.0", "id": 2, "result": "0x2a"},
            ]
        )
        self.assertEqual(d["balance_wei"], 0x1BC16D674EC80000)
        self.assertEqual(d["nonce"], 42)
        self.assertIsNone(wi.parse_eth_rpc([{"jsonrpc": "2.0", "id": 1, "result": "0x1"}]))

    def test_parse_etherscan_txlist(self) -> None:
        d = wi.parse_etherscan_txlist(
            {
                "status": "1",
                "result": [
                    {"hash": "0xabc", "timeStamp": "1438913923", "value": "1000"}
                ],
            }
        )
        self.assertEqual(d["hash"], "0xabc")
        self.assertEqual(d["time"], "1438913923")
        self.assertIsNone(wi.parse_etherscan_txlist({"status": "0", "result": []}))

    def test_parse_binlist(self) -> None:
        d = wi.parse_binlist(
            {
                "number": {},
                "scheme": "visa",
                "type": "debit",
                "brand": "Visa Classic/Dankort",
                "country": {"alpha2": "DK", "name": "Denmark", "emoji": "🇩🇰"},
                "bank": {"name": "Jyske Bank A/S"},
            }
        )
        self.assertEqual(d["scheme"], "visa")
        self.assertEqual(d["country_name"], "Denmark")
        self.assertEqual(d["bank"], "Jyske Bank A/S")
        self.assertIsNone(wi.parse_binlist({"error": "not found"}))

    def test_parse_ddg(self) -> None:
        d = wi.parse_ddg(
            {
                "Heading": "Edward Snowden",
                "AbstractText": "Former NSA contractor.",
                "AbstractURL": "https://en.wikipedia.org/wiki/Edward_Snowden",
                "RelatedTopics": [
                    {"FirstURL": "https://example.com/a", "Text": "Topic A"},
                    {"FirstURL": "https://example.com/b", "Text": "Topic B"},
                ],
            }
        )
        self.assertEqual(d["heading"], "Edward Snowden")
        self.assertEqual(len(d["related"]), 2)
        self.assertIsNone(wi.parse_ddg({"Heading": "x", "Abstract": "", "AbstractText": ""}))

    def test_parse_abuseipdb(self) -> None:
        d = wi.parse_abuseipdb(
            {"data": {"abuseConfidenceScore": 45, "totalReports": 12, "isTor": False}}
        )
        self.assertEqual(d["score"], 45)
        self.assertEqual(d["reports"], 12)
        self.assertIsNone(wi.parse_abuseipdb(None))

    def test_parse_shodan_host(self) -> None:
        d = wi.parse_shodan_host(
            {
                "ip_str": "8.8.8.8",
                "ports": [443, 53, 443],
                "hostnames": ["dns.google"],
                "tags": ["pqc"],
                "vulns": {"CVE-2021-1234": {"verified": False}},
                "org": "Google LLC",
                "os": None,
                "last_update": "2026-12-01T10:00:00.000000",
                "data": [
                    {"port": 443, "cpe": ["cpe:/a:google:dns", "cpe:/a:google:dns"]},
                    {"port": 53},
                ],
            }
        )
        self.assertEqual(d["ports"], [53, 443])  # sorted + deduped
        self.assertEqual(d["hostnames"], ["dns.google"])
        self.assertEqual(d["vulns"], ["CVE-2021-1234"])  # dict form → keys
        self.assertEqual(d["cpes"], ["cpe:/a:google:dns"])  # deduped across banners
        self.assertEqual(d["org"], "Google LLC")
        self.assertEqual(d["last_update"], "2026-12-01")
        self.assertIsNone(d["os"])

    def test_parse_shodan_host_unknown(self) -> None:
        self.assertIsNone(wi.parse_shodan_host({"error": "No information available"}))
        self.assertIsNone(wi.parse_shodan_host({}))
        self.assertIsNone(wi.parse_shodan_host(None))


class NewSources(unittest.TestCase):
    """Parsers for the keyless sources added with the Shodan / RDAP / DoH /
    mempool addition. Fixtures captured live from this machine on 2026-12-03."""

    def test_parse_internetdb(self) -> None:
        d = wi.parse_internetdb(
            {
                "cpes": [],
                "hostnames": ["test.aqa.org.uk", "dns.google"],
                "ip": "8.8.8.8",
                "ports": [443, 53],
                "tags": ["pqc"],
                "vulns": [],
            }
        )
        self.assertEqual(d["ports"], [53, 443])
        self.assertEqual(d["hostnames"][1], "dns.google")
        self.assertEqual(d["tags"], ["pqc"])
        self.assertEqual(d["vulns"], [])

    def test_parse_internetdb_unknown(self) -> None:
        # internetdb answers 'No information available' for unindexed hosts
        self.assertIsNone(wi.parse_internetdb({"detail": "No information available"}))
        self.assertIsNone(wi.parse_internetdb({}))
        self.assertIsNone(wi.parse_internetdb(None))

    def test_parse_rdap(self) -> None:
        d = wi.parse_rdap(
            {
                "objectClassName": "domain",
                "ldhName": "GITHUB.COM",
                "status": ["client delete prohibited", "client transfer prohibited"],
                "events": [
                    {"eventAction": "registration", "eventDate": "2007-10-09T18:20:50Z"},
                    {"eventAction": "expiration", "eventDate": "2028-10-09T18:20:50Z"},
                    {"eventAction": "last changed", "eventDate": "2026-09-07T09:22:52Z"},
                    {"eventAction": "last update of RDAP database", "eventDate": "2026-12-03T05:37:58Z"},
                ],
                "nameservers": [
                    {"objectClassName": "nameserver", "ldhName": "DNS1.P08.NSONE.NET"},
                    {"objectClassName": "nameserver", "ldhName": "NS-1283.AWSDNS-32.ORG"},
                ],
                "entities": [
                    {
                        "objectClassName": "entity",
                        "roles": ["registrar"],
                        "vcardArray": [
                            "vcard",
                            [
                                ["version", {}, "text", "4.0"],
                                ["fn", {}, "text", "MarkMonitor Inc."],
                            ],
                        ],
                    }
                ],
            }
        )
        self.assertEqual(d["domain"], "github.com")
        self.assertEqual(d["registrar"], "MarkMonitor Inc.")
        self.assertEqual(d["created"], "2007-10-09")
        self.assertEqual(d["expires"], "2028-10-09")
        self.assertIn("DNS1.P08.NSONE.NET", d["nameservers"])
        self.assertIsNone(wi.parse_rdap({"errorCode": 404}))
        self.assertIsNone(wi.parse_rdap(None))

    def test_parse_dns_mx(self) -> None:
        d = wi.parse_dns_mx(
            {
                "Status": 0,
                "Answer": [
                    {"name": "gmail.com.", "type": 15, "TTL": 1441, "data": "30 alt3.gmail-smtp-in.l.google.com."},
                    {"name": "gmail.com.", "type": 15, "TTL": 1441, "data": "5 gmail-smtp-in.l.google.com."},
                    {"name": "gmail.com.", "type": 1, "TTL": 300, "data": "142.250.1.1"},
                ],
            }
        )
        self.assertEqual(d[0][1], "gmail-smtp-in.l.google.com")
        self.assertEqual(len(d), 2)  # the A record is ignored
        self.assertTrue(all(isinstance(prio, int) for prio, _ in d))

        # NXDOMAIN / no MX: a definite "no mail here", not a failed lookup
        self.assertEqual(wi.parse_dns_mx({"Status": 3}), [])
        self.assertIsNone(wi.parse_dns_mx(None))

    def test_mail_provider(self) -> None:
        self.assertEqual(
            wi.mail_provider([(5, "gmail-smtp-in.l.google.com")]),
            "Google Workspace / Gmail",
        )
        self.assertEqual(
            wi.mail_provider([(10, "example-com.mail.protection.outlook.com")]),
            "Microsoft 365 / Outlook",
        )
        self.assertIsNone(wi.mail_provider([(10, "mx.self-hosted.example")]))
        self.assertIsNone(wi.mail_provider([]))
        self.assertIsNone(wi.mail_provider(None))

    def test_parse_mempool(self) -> None:
        d = wi.parse_mempool(
            {
                "address": "bc1qgdjqv0av3q56jvd82tkdjpy7gdp9ut8tlqmgrpmv24sq90ecnvqqjwvw97",
                "chain_stats": {
                    "funded_txo_count": 365,
                    "funded_txo_sum": 533475984315303,
                    "spent_txo_count": 296,
                    "spent_txo_sum": 517774975978040,
                    "tx_count": 357,
                },
                "mempool_stats": {"funded_txo_count": 0, "spent_txo_count": 0, "tx_count": 0},
            }
        )
        self.assertEqual(d["n_tx"], 357)
        self.assertEqual(d["total_received"], 533475984315303)
        self.assertEqual(d["final_balance"], 533475984315303 - 517774975978040)
        self.assertIsNone(wi.parse_mempool({"error": "not found"}))
        self.assertIsNone(wi.parse_mempool(None))


if __name__ == "__main__":
    unittest.main()
