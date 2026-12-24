"""Background jobs for long-running commands (/sherlock, /harvest, /investigate, ...).

A handler submits a factory and returns at once; the job runs as its own task,
reports progress through Job.progress, and delivers its result to the chat.
At most MAX_CONCURRENT jobs run at once; the rest wait as "queued".

Jobs live in memory: a bot restart drops the queue (results already delivered
stay in chat). Each job belongs to the operator who submitted it.
"""
from __future__ import annotations

import asyncio
import itertools
import logging
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable

from aiogram import Bot
from aiogram.types import BufferedInputFile

from utils.fmt import clip, esc

LOG = logging.getLogger("jobs")

MAX_CONCURRENT = 2
KEEP_FINISHED = 50

Outcome = tuple[str, "tuple[str, bytes] | None"]
Factory = Callable[["Job"], Awaitable[Outcome]]


@dataclass
class Job:
    id: int
    kind: str
    owner_id: int
    title: str
    status: str = "queued"
    progress: str = ""
    created: float = field(default_factory=time.monotonic)
    task: asyncio.Task | None = None


class JobManager:
    def __init__(self, max_concurrent: int = MAX_CONCURRENT):
        self._jobs: dict[int, Job] = {}
        self._ids = itertools.count(1)
        self._sem = asyncio.Semaphore(max_concurrent)

    def submit(
        self,
        bot: Bot,
        chat_id: int,
        owner_id: int,
        kind: str,
        title: str,
        factory: Factory,
    ) -> Job:
        job = Job(next(self._ids), kind, owner_id, title)
        self._jobs[job.id] = job
        self._trim()
        job.task = asyncio.create_task(self._run(job, bot, chat_id, factory))
        return job

    async def _run(self, job: Job, bot: Bot, chat_id: int, factory: Factory) -> None:
        try:
            async with self._sem:
                job.status = "running"
                text, file = await factory(job)
            job.status = "done"
            await _deliver(bot, chat_id, text, file)
        except asyncio.CancelledError:
            job.status = "cancelled"
            await bot.send_message(chat_id, f"⏹ Job #{job.id} cancelled.")
        except Exception as e:
            job.status = "failed"
            LOG.exception("job %s (%s) failed", job.id, job.kind)
            await bot.send_message(
                chat_id, f"❗ Job #{job.id} ({esc(job.kind)}) failed: {esc(str(e))[:300]}"
            )

    def list(self, owner_id: int, limit: int = 20) -> list[Job]:
        mine = [j for j in self._jobs.values() if j.owner_id == owner_id]
        return sorted(mine, key=lambda j: j.id, reverse=True)[:limit]

    def cancel(self, job_id: int, owner_id: int) -> bool:
        job = self._jobs.get(job_id)
        if job is None or job.owner_id != owner_id or job.task is None or job.task.done():
            return False
        job.task.cancel()
        return True

    def _trim(self) -> None:
        finished = [j for j in self._jobs.values() if j.task is not None and j.task.done()]
        for job in sorted(finished, key=lambda j: j.id)[: max(0, len(finished) - KEEP_FINISHED)]:
            self._jobs.pop(job.id, None)


async def _deliver(bot: Bot, chat_id: int, text: str, file: tuple[str, bytes] | None) -> None:
    if file is None:
        await bot.send_message(chat_id, clip(text), disable_web_page_preview=True)
        return
    filename, data = file
    await bot.send_document(
        chat_id,
        BufferedInputFile(data, filename=filename),
        caption=clip(text, 1000),
    )


manager = JobManager()
