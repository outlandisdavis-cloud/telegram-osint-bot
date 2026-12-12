"""Job queue behaviour: delivery, failure, ownership-checked cancel, and the
concurrency limit. Uses a fake bot that records what would have been sent."""
import asyncio
import unittest

from services.jobs import JobManager


class FakeBot:
    def __init__(self):
        self.messages: list[tuple[int, str]] = []
        self.documents: list[tuple[int, str, str]] = []

    async def send_message(self, chat_id, text, **_):
        self.messages.append((chat_id, text))

    async def send_document(self, chat_id, document, caption=None, **_):
        self.documents.append((chat_id, document.filename, caption or ""))


async def _settle(times: int = 5) -> None:
    for _ in range(times):
        await asyncio.sleep(0)


class JobDelivery(unittest.IsolatedAsyncioTestCase):
    async def test_text_result_is_delivered(self) -> None:
        bot, jobs = FakeBot(), JobManager()

        async def factory(job):
            return ("all done", None)

        job = jobs.submit(bot, 100, 1, "demo", "demo job", factory)
        await job.task
        self.assertEqual(job.status, "done")
        self.assertEqual(bot.messages, [(100, "all done")])

    async def test_file_result_is_sent_as_document(self) -> None:
        bot, jobs = FakeBot(), JobManager()

        async def factory(job):
            return ("summary", ("out.txt", b"data"))

        job = jobs.submit(bot, 100, 1, "demo", "demo job", factory)
        await job.task
        self.assertEqual(bot.documents, [(100, "out.txt", "summary")])

    async def test_failure_is_reported_not_raised(self) -> None:
        bot, jobs = FakeBot(), JobManager()

        async def factory(job):
            raise RuntimeError("upstream exploded")

        job = jobs.submit(bot, 100, 1, "demo", "demo job", factory)
        await job.task
        self.assertEqual(job.status, "failed")
        self.assertIn("upstream exploded", bot.messages[0][1])


class JobControl(unittest.IsolatedAsyncioTestCase):
    async def test_cancel_only_by_owner(self) -> None:
        bot, jobs = FakeBot(), JobManager()
        gate = asyncio.Event()

        async def factory(job):
            await gate.wait()
            return ("never", None)

        job = jobs.submit(bot, 100, owner_id=1, kind="demo", title="long", factory=factory)
        await _settle()
        self.assertFalse(jobs.cancel(job.id, owner_id=2))  # someone else's job
        self.assertTrue(jobs.cancel(job.id, owner_id=1))
        await job.task
        self.assertEqual(job.status, "cancelled")
        self.assertIn("cancelled", bot.messages[0][1])

    async def test_concurrency_limit_queues_extra_jobs(self) -> None:
        bot, jobs = FakeBot(), JobManager(max_concurrent=1)
        gate = asyncio.Event()

        async def slow(job):
            await gate.wait()
            return ("ok", None)

        first = jobs.submit(bot, 100, 1, "demo", "first", slow)
        second = jobs.submit(bot, 100, 1, "demo", "second", slow)
        await _settle()
        self.assertEqual(first.status, "running")
        self.assertEqual(second.status, "queued")
        gate.set()
        await asyncio.gather(first.task, second.task)
        self.assertEqual((first.status, second.status), ("done", "done"))

    async def test_list_is_per_owner_newest_first(self) -> None:
        bot, jobs = FakeBot(), JobManager()

        async def quick(job):
            return ("ok", None)

        a = jobs.submit(bot, 100, 1, "demo", "a", quick)
        b = jobs.submit(bot, 100, 1, "demo", "b", quick)
        c = jobs.submit(bot, 100, 2, "demo", "c", quick)
        await asyncio.gather(a.task, b.task, c.task)
        mine = jobs.list(1)
        self.assertEqual([j.id for j in mine], [b.id, a.id])
        self.assertEqual(jobs.list(2)[0].id, c.id)


if __name__ == "__main__":
    unittest.main()
