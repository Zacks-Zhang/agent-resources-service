from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Protocol

from . import request as renderer_request
from .errors import ErrorCode, RendererError


class QueueJob(Protocol):
    future: asyncio.Future[object]
    queue_deadline: float
    abort: asyncio.Event
    queued: bool
    queue_timer: asyncio.TimerHandle | None


@dataclass(slots=True)
class Job:
    request: renderer_request.RendererRequest
    future: asyncio.Future[object]
    queue_deadline: float
    execution_deadline: float | None = None
    abort: asyncio.Event = field(default_factory=asyncio.Event)
    queued: bool = True
    queue_timer: asyncio.TimerHandle | None = None


def _reject(job: QueueJob, code: ErrorCode) -> None:
    if not job.future.done():
        job.future.set_exception(RendererError(code))


def _queued_job_is_live(job: QueueJob) -> bool:
    return (
        job.queued
        and not job.abort.is_set()
        and not job.future.done()
        and asyncio.get_running_loop().time() < job.queue_deadline
    )


def rewrite_queue[JobT: QueueJob](queue: asyncio.Queue[JobT], target: JobT | None = None) -> None:
    live: list[JobT] = []
    while True:
        try:
            queued = queue.get_nowait()
        except asyncio.QueueEmpty:
            break
        queue.task_done()
        if queued is not target and _queued_job_is_live(queued):
            live.append(queued)
            continue
        queued.queued = False
        if queued.queue_timer is not None:
            queued.queue_timer.cancel()
        _reject(queued, ErrorCode.UNAVAILABLE)
    for queued in live:
        queue.put_nowait(queued)


def purge_inactive_queued[JobT: QueueJob](queue: asyncio.Queue[JobT]) -> None:
    rewrite_queue(queue)


def discard_queued[JobT: QueueJob](queue: asyncio.Queue[JobT], job: JobT) -> None:
    if job.queued:
        rewrite_queue(queue, target=job)


def abort_if_cancelled[JobT: QueueJob](
    queue: asyncio.Queue[JobT],
    job: JobT,
    future: asyncio.Future[object],
) -> None:
    if future.cancelled():
        job.abort.set()
        discard_queued(queue, job)


def fail_queued[JobT: QueueJob](queue: asyncio.Queue[JobT]) -> None:
    while True:
        try:
            job = queue.get_nowait()
        except asyncio.QueueEmpty:
            return
        job.queued = False
        if job.queue_timer is not None:
            job.queue_timer.cancel()
        _reject(job, ErrorCode.UNAVAILABLE)
        queue.task_done()
