"""Tests for the second-wave capabilities: media fingerprints, public channel
posts, content/timing similarity, aliases, knowledge fallback, entity graph,
infrastructure watches, erasure, timelines and graph analytics.

Everything here is offline: Pillow images are generated in-memory, HTML and API
payloads are fixtures captured from the live endpoints (2026-12-03).
"""
import io
import unittest
from collections import Counter

from PIL import Image

from services import aliases, entities, knowledge, media_intel, public_posts
from services import similarity, sources
from services import web_intel as wi
from services.graph import analyse, build_graph, format_analysis
from services.infra import classify as infra_classify
from services.infra import diff as infra_diff
from services.investigate import diff_findings, fmt_value
from tests.helpers import GROUP_ID, make_fixture_db


def _png(color=(10, 40, 90), size=(32, 32)) -> bytes:
    buffer = io.BytesIO()
    Image.new("RGB", size, color).save(buffer, format="PNG")
    return buffer.getvalue()


def _gradient_png() -> bytes:
    image = Image.new("RGB", (32, 32))
    for x in range(32):
        for y in range(32):
            image.putpixel((x, y), (x * 8, y * 8, 128))
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


class MediaFingerprints(unittest.TestCase):
    def test_available(self) -> None:
        self.assertTrue(media_intel.available())

    def test_dhash_is_stable_and_hex(self) -> None:
        data = _gradient_png()
        first = media_intel.dhash(data)
        self.assertIsNotNone(first)
        self.assertEqual(len(first), 16)
        self.assertEqual(first, media_intel.dhash(data))  # deterministic
        self.assertEqual(media_intel.hamming(first, first), 0)

    def test_dhash_rejects_non_images(self) -> None:
        self.assertIsNone(media_intel.dhash(b"not an image at all"))
        self.assertIsNone(media_intel.dhash(b""))

    def test_hamming_extremes(self) -> None:
        self.assertEqual(media_intel.hamming("0000000000000000", "ffffffffffffffff"), 64)
        self.assertEqual(media_intel.hamming("0f0f0f0f0f0f0f0f", "0f0f0f0f0f0f0f0f"), 0)

    def test_exif_roundtrip(self) -> None:
        image = Image.new("RGB", (24, 24), (200, 10, 10))
        exif = Image.Exif()
        exif[0x010F] = "TestMake"
        exif[0x0110] = "TestModel"
        exif[0x0131] = "TestSoft"
        buffer = io.BytesIO()
        image.save(buffer, format="JPEG", exif=exif)
        summary = media_intel.exif_summary(buffer.getvalue())
        self.assertIsNotNone(summary)
        self.assertEqual(summary["make"], "TestMake")
        self.assertEqual(summary["model"], "TestModel")
        self.assertEqual(summary["software"], "TestSoft")

    def test_exif_absent(self) -> None:
        self.assertIsNone(media_intel.exif_summary(_png()))

    def test_gps_links(self) -> None:
        link = media_intel.gps_links((51.5, -0.12))
        self.assertIn("mlat=51.5", link)
        self.assertIn("openstreetmap.org", link)


class PublicPosts(unittest.TestCase):
    HTML = """
    <div class="tgme_widget_message" data-post="durov/12">
      <div class="tgme_widget_message_text js-message_text" dir="auto">
        Second <tg-emoji emoji-id="1"><b>🙂</b></tg-emoji> post<br/>with a break
      </div>
      <time datetime="2026-12-02T10:00:00+00:00" class="time"></time>
    </div>
    <div class="tgme_widget_message" data-post="durov/11">
      <div class="tgme_widget_message_text js-message_text" dir="auto">First post</div>
      <time datetime="2026-12-01T09:00:00+00:00" class="time"></time>
    </div>
    """

    def test_parse_two_posts_oldest_first(self) -> None:
        posts = public_posts.parse_channel_posts(self.HTML, "durov")
        self.assertEqual([p["post_id"] for p in posts], [11, 12])
        self.assertEqual(posts[0]["text"], "First post")
        self.assertIn("Second", posts[1]["text"])
        self.assertIn("with a break", posts[1]["text"])
        self.assertNotIn("<b>", posts[1]["text"])
        self.assertEqual(posts[1]["url"], "https://t.me/durov/12")
        self.assertEqual(posts[1]["ts"], "2026-12-02T10:00:00+00:00")

    def test_duplicates_collapse(self) -> None:
        doubled = self.HTML + self.HTML
        posts = public_posts.parse_channel_posts(doubled, "durov")
        self.assertEqual(len(posts), 2)

    def test_empty_and_garbage(self) -> None:
        self.assertEqual(public_posts.parse_channel_posts("", "durov"), [])
        self.assertEqual(public_posts.parse_channel_posts("<html>404</html>", "durov"), [])


class Similarity(unittest.TestCase):
    def test_tokens_drop_stopwords(self) -> None:
        self.assertEqual(similarity.tokens("the quick brown fox"), ["quick", "brown", "fox"])
        self.assertEqual(similarity.tokens(None), [])

    def test_cosine(self) -> None:
        a = Counter({"alpha": 2, "beta": 1})
        self.assertAlmostEqual(similarity.cosine(a, a), 1.0)
        self.assertEqual(similarity.cosine(a, Counter({"gamma": 3})), 0.0)
        self.assertIsNone(similarity.cosine(Counter(), a))

    def test_histogram_overlap(self) -> None:
        night = [0.0] * 24
        night[23] = 1.0
        self.assertAlmostEqual(similarity.histogram_overlap(night, night), 1.0)
        day = [0.0] * 24
        day[12] = 1.0
        self.assertAlmostEqual(similarity.histogram_overlap(night, day), 0.0)

    def test_combine_renormalizes(self) -> None:
        full = similarity.combine(1.0, 1.0, 1.0)
        self.assertAlmostEqual(full, 1.0)
        partial = similarity.combine(1.0, None, None)
        self.assertAlmostEqual(partial, 1.0)
        mixed = similarity.combine(0.0, 1.0, None)
        self.assertAlmostEqual(mixed, 0.5)

    def test_percent(self) -> None:
        self.assertEqual(similarity.percent(None), "—")
        self.assertEqual(similarity.percent(0.42), "42%")


class Aliases(unittest.TestCase):
    def test_variants_are_valid_and_exclude_base(self) -> None:
        found = aliases.variants("john_doe")
        self.assertTrue(found)
        self.assertNotIn("john_doe", found)
        for handle in found:
            self.assertRegex(handle, r"^[A-Za-z][A-Za-z0-9_]{3,31}$")
        self.assertEqual(len(found), len(set(found)))

    def test_variants_respect_limit(self) -> None:
        self.assertLessEqual(len(aliases.variants("someone", limit=4)), 4)

    def test_empty_input(self) -> None:
        self.assertEqual(aliases.variants(""), [])
        self.assertEqual(aliases.variants("@"), [])


class KnowledgeFallback(unittest.TestCase):
    def test_parse_search(self) -> None:
        rows = knowledge.parse_search(
            {"query": {"search": [{"title": "Pavel Durov", "snippet": "<span>founder</span>"}]}}
        )
        self.assertEqual(rows[0]["title"], "Pavel Durov")
        self.assertEqual(rows[0]["snippet"], "founder")
        self.assertEqual(knowledge.parse_search(None), [])

    def test_parse_summary(self) -> None:
        summary = knowledge.parse_summary(
            {
                "type": "standard",
                "title": "Pavel Durov",
                "description": "Russian entrepreneur",
                "extract": "Pavel Valeryevich Durov is ...",
                "content_urls": {"desktop": {"page": "https://en.wikipedia.org/wiki/Pavel_Durov"}},
                "wikibase_item": "Q149067",
            }
        )
        self.assertEqual(summary["wikibase"], "Q149067")
        self.assertEqual(summary["url"], "https://en.wikipedia.org/wiki/Pavel_Durov")
        self.assertIsNone(knowledge.parse_summary({"type": "disambiguation"}))
        self.assertIsNone(knowledge.parse_summary(None))

    def test_parse_handles(self) -> None:
        claims = {
            "entities": {
                "Q149067": {
                    "claims": {
                        "P2002": [{"mainsnak": {"datavalue": {"value": "durov"}}}],
                        "P2003": [{"mainsnak": {"datavalue": {"value": "durov"}}}],
                        "P856": [{"mainsnak": {"datavalue": {"value": "https://durov.com/"}}}],
                        "P9999": [{"mainsnak": {"datavalue": {"value": "ignored"}}}],
                    }
                }
            }
        }
        handles = knowledge.parse_handles(claims)
        self.assertEqual(handles["X / Twitter"], "https://x.com/durov")
        self.assertEqual(handles["Instagram"], "https://instagram.com/durov")
        self.assertEqual(handles["official site"], "https://durov.com/")
        self.assertEqual(len(handles), 3)
        self.assertEqual(knowledge.parse_handles(None), {})


class MailAuth(unittest.TestCase):
    def test_parse_dns_txt_collapses_chunks(self) -> None:
        payload = {
            "Status": 0,
            "Answer": [
                {"type": 16, "data": '"v=spf1 include:_spf.google.com -all"'},
                {"type": 5, "data": "ignored.example."},
                {"type": 16, "data": '"v=DMARC1; p=reject; rua=mailto:d@example.com"'},
            ],
        }
        records = wi.parse_dns_txt(payload)
        self.assertEqual(len(records), 2)
        self.assertTrue(records[0].startswith("v=spf1"))
        self.assertEqual(wi.parse_dns_txt(None), None)

    def test_summarise(self) -> None:
        summary = wi.summarise_mail_auth(
            ["v=spf1 include:_spf.google.com -all"],
            ["v=DMARC1; p=quarantine; sp=reject"],
        )
        self.assertEqual(summary["spf_all"], "-all")
        self.assertEqual(summary["dmarc_policy"], "quarantine")

    def test_missing(self) -> None:
        summary = wi.summarise_mail_auth([], [])
        self.assertIsNone(summary["spf"])
        self.assertIsNone(summary["dmarc_policy"])


class ProviderHealth(unittest.TestCase):
    def test_record_and_snapshot(self) -> None:
        sources.reset()
        sources.record_ok("api.example.com")
        sources.record_error("api.example.com", "rate_limited", "HTTP 429")
        rows = sources.snapshot()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].calls, 2)
        self.assertEqual(rows[0].errors, 1)
        self.assertEqual(rows[0].rate_limited, 1)
        self.assertEqual(sources.status_label(rows[0]), "failing")
        sources.reset()
        self.assertEqual(sources.snapshot(), [])


class InfraClassification(unittest.TestCase):
    def test_classify(self) -> None:
        self.assertEqual(infra_classify("example.com"), ("domain", "example.com"))
        self.assertEqual(infra_classify("https://example.com/x"), ("domain", "example.com"))
        self.assertEqual(infra_classify("8.8.8.8"), ("ip", "8.8.8.8"))
        self.assertEqual(infra_classify("Someone@Example.COM"), ("email", "someone@example.com"))
        self.assertEqual(infra_classify("+15551234567"), ("phone", "+15551234567"))
        self.assertIsNone(infra_classify("durov"))  # usernames never contain dots
        self.assertIsNone(infra_classify("t.me/durov"))  # links are handles, not domains
        self.assertIsNone(infra_classify("https://t.me/somechannel"))
        self.assertIsNone(infra_classify("not a target"))

    def test_diff_reports_changes(self) -> None:
        old = {"registrar": "A", "expires": "2030-01-01", "ports": "80", "checked_at": 1}
        new = {"registrar": "B", "expires": "2030-01-01", "ports": "80,443", "vulns": "CVE-1"}
        changes = infra_diff(old, new)
        joined = "\n".join(changes)
        self.assertIn("registrar", joined)
        self.assertIn("ports", joined)
        self.assertIn("vulns", joined)
        self.assertNotIn("expires", joined)
        self.assertNotIn("checked_at", joined)

    def test_diff_empty(self) -> None:
        self.assertEqual(infra_diff({}, {}), [])


class EntityGraph(unittest.IsolatedAsyncioTestCase):
    async def test_link_and_neighbourhood(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)

        self.assertTrue(
            await entities.link(
                db, "email", "Anna@Example.com", "handle", "anna", "handle_guess",
                confidence=0.3,
            )
        )
        node = await db.entity_get("email", "anna@example.com")  # normalized
        self.assertIsNotNone(node)

        data = await entities.neighbourhood(db, "email", "anna@example.com")
        self.assertEqual(len(data["nodes"]), 2)
        self.assertEqual(len(data["edges"]), 1)
        self.assertEqual(data["edges"][0]["relation"], "handle_guess")

    async def test_record_findings_links_telegram_and_github(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)

        edges = await entities.record_findings(
            db,
            "email",
            "anna@example.com",
            {"telegram_user": 1, "github": ["annadev"], "resolved_ip": "8.8.8.8"},
        )
        self.assertGreaterEqual(edges, 4)  # telegram + github + ip + handle guess
        data = await entities.neighbourhood(db, "email", "anna@example.com")
        kinds = {node["kind"] for node in data["nodes"]}
        self.assertIn("user", kinds)
        self.assertIn("handle", kinds)
        self.assertIn("ip", kinds)

    async def test_missing_node(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)
        data = await entities.neighbourhood(db, "domain", "unknown.example")
        self.assertIsNone(data["root"])


class ErasureAndTimeline(unittest.IsolatedAsyncioTestCase):
    async def test_forget_user_erases_everything(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)
        await db.set_user_photo(1, "0f0f0f0f0f0f0f0f")
        await db.watch_add(owner_id=9, dest_chat_id=9, kind="user", target_id=1)

        counts = await db.forget_user(1)
        self.assertEqual(counts["users"], 1)
        self.assertIsNone(await db.get_user(1))
        self.assertIsNone(await db.get_user_photo(1))
        self.assertEqual(await db.name_history(1), [])
        self.assertEqual(await db.user_chats(1), [])
        self.assertEqual(await db.watches_for_user(1), [])
        self.assertEqual(await db.user_timeline(1), [])
        # Anna's messages are gone; Bob's survive
        self.assertEqual(len(await db.search_messages("hello")), 0)
        self.assertEqual(len(await db.search_messages("bitcoin")), 1)

    async def test_forget_identifier(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)
        await entities.record_findings(db, "email", "anna@example.com", {"telegram_user": 1})
        case_id = await db.investigation_add(1, "anna@example.com", "email", "report")
        self.assertIsNotNone(await db.investigation_get(case_id))

        counts = await db.forget_identifier("anna@example.com")
        self.assertEqual(counts["cases"], 1)
        self.assertIsNone(await db.entity_get("email", "anna@example.com"))

    async def test_timeline_merges_sources(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)
        events = await db.user_timeline(1)
        kinds = {event["kind"] for event in events}
        self.assertIn("name", kinds)
        self.assertIn("sighting", kinds)
        self.assertIn("message", kinds)
        self.assertEqual(events, sorted(events, key=lambda e: e["ts"], reverse=True))
        self.assertLessEqual(len(events), 60)

    async def test_recent_user_messages(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)
        rows = await db.recent_user_messages([1, 2], per_user=10)
        by_user: dict[int, list] = {}
        for row in rows:
            by_user.setdefault(int(row["user_id"]), []).append(row["text"])
        self.assertEqual(len(by_user[1]), 1)
        self.assertEqual(len(by_user[2]), 1)
        self.assertEqual(await db.recent_user_messages([]), [])


class PublicPostsDb(unittest.IsolatedAsyncioTestCase):
    async def test_add_search_count(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)
        posts = [
            {"post_id": 2, "ts": "2026-12-02T00:00:00+00:00", "text": "second post about bitcoin", "url": "u2"},
            {"post_id": 1, "ts": "2026-12-01T00:00:00+00:00", "text": "first post", "url": "u1"},
        ]
        self.assertEqual(await db.public_posts_add("@TestChan", posts), 2)
        self.assertEqual(await db.public_posts_add("@testchan", posts), 0)  # idempotent
        self.assertEqual(await db.public_posts_count("testchan"), 2)

        hits = await db.search_public_posts("bitcoin")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["handle"], "testchan")
        self.assertEqual(await db.search_public_posts("100%"), [])


class InfraWatchesDb(unittest.IsolatedAsyncioTestCase):
    async def test_add_list_remove_update(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)
        self.assertTrue(await db.infra_watch_add(5, GROUP_ID, "domain", "Example.com"))
        self.assertFalse(await db.infra_watch_add(5, GROUP_ID, "domain", "example.com"))
        rows = await db.infra_watch_list(5)
        self.assertEqual(rows[0]["target"], "example.com")
        self.assertIsNone(rows[0]["last_run_ts"])

        await db.infra_watch_update(rows[0]["id"], {"registrar": "X"})
        refreshed = (await db.infra_watch_list(5))[0]
        self.assertIsNotNone(refreshed["last_run_ts"])
        self.assertIn("registrar", refreshed["snapshot"])
        self.assertTrue(await db.infra_watch_remove(5, "domain", "example.com"))
        self.assertEqual(await db.infra_watch_list(5), [])


class BtcFlow(unittest.TestCase):
    """One-hop counterparty parsing from mempool.space transaction JSON."""

    def test_received_and_sent(self) -> None:
        txs = [
            {
                "status": {"block_time": 1_700_000_000},
                "vin": [{"prevout": {"scriptpubkey_address": "SENDER1", "value": 50_000}}],
                "vout": [{"scriptpubkey_address": "OTHER", "value": 10_000}],
            },
            {
                "status": {"block_time": 1_700_000_600},
                "vin": [{"prevout": {"scriptpubkey_address": "ME", "value": 10_000}}],
                "vout": [
                    {"scriptpubkey_address": "RECIP", "value": 9_000},
                    {"scriptpubkey_address": "ME", "value": 1_000},
                ],
            },
        ]
        flow = wi.parse_btc_txs(txs, "me")
        self.assertEqual(flow["txs"], 2)
        self.assertEqual(flow["received_from"], [("sender1", 50_000, 1)])
        self.assertEqual(flow["sent_to"], [("recip", 9_000, 1)])
        self.assertEqual((flow["first_seen"], flow["last_seen"]), (1_700_000_000, 1_700_000_600))
        self.assertIsNone(wi.parse_btc_txs(None, "me"))

    def test_change_and_self_payments_ignored(self) -> None:
        txs = [
            {
                "vin": [{"prevout": {"scriptpubkey_address": "ME", "value": 5_000}}],
                "vout": [{"scriptpubkey_address": "ME", "value": 5_000}],
            }
        ]
        flow = wi.parse_btc_txs(txs, "ME")
        self.assertEqual(flow["sent_to"], [])
        self.assertEqual(flow["received_from"], [])
        self.assertEqual(flow["txs"], 1)


class CasesWithFindings(unittest.IsolatedAsyncioTestCase):
    async def test_findings_roundtrip_and_previous(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)
        first = await db.investigation_add(
            1, "example.com", "domain", "report one", {"registrar": "A"}, "hash1"
        )
        row = await db.investigation_get(first)
        self.assertIn('"registrar": "A"', row["findings"])
        self.assertEqual(row["report_hash"], "hash1")

        second = await db.investigation_add(
            1, "example.com", "domain", "report two", {"registrar": "B"}, "hash2"
        )
        previous = await db.investigation_previous("example.com", "domain", second)
        self.assertEqual(previous["id"], first)

    async def test_shared_case_is_visible_to_other_operators(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)
        case_id = await db.investigation_add(7, "8.8.8.8", "ip", "report", {"ports": [53]}, "h")
        self.assertFalse((await db.investigation_get(case_id))["shared"])
        self.assertEqual([r["id"] for r in await db.investigations_recent(9)], [])

        self.assertTrue(await db.investigation_set_shared(case_id, True))
        self.assertEqual([r["id"] for r in await db.investigations_recent(9)], [case_id])
        self.assertEqual([r["id"] for r in await db.investigations_recent(7)], [case_id])

        await db.investigation_set_shared(case_id, False)
        self.assertEqual([r["id"] for r in await db.investigations_recent(9)], [])

    def test_diff_and_format(self) -> None:
        changes = diff_findings({"a": 1, "b": [1, 2]}, {"a": 2, "b": [1, 2], "c": True})
        keys = {change[0] for change in changes}
        self.assertEqual(keys, {"a", "c"})
        self.assertEqual(fmt_value(None), "—")
        self.assertEqual(fmt_value([1, 2]), "1, 2")
        self.assertEqual(fmt_value(True), "yes")


class GraphAnalytics(unittest.IsolatedAsyncioTestCase):
    async def test_analyse_fixture(self) -> None:
        db = await make_fixture_db()
        self.addAsyncCleanup(db.close)
        graph = build_graph(await db.export_memberships())
        stats = analyse(graph)
        self.assertEqual(stats["nodes"], 5)
        self.assertEqual(stats["edges"], 5)
        self.assertEqual(stats["components"][0], 5)
        self.assertTrue(stats["hubs"])
        self.assertTrue(stats["brokers"])
        self.assertTrue(stats["communities"])

        text = format_analysis(graph, stats)
        self.assertIn("Network analysis", text)
        self.assertIn("5 nodes", text)
        self.assertIn("Brokers", text)

    async def test_empty_graph(self) -> None:
        self.assertEqual(analyse(build_graph([]))["nodes"], 0)
        self.assertIn("empty", format_analysis(build_graph([]), analyse(build_graph([]))))


if __name__ == "__main__":
    unittest.main()
