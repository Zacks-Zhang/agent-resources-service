from __future__ import annotations

import asyncio
from typing import Any

import pytest

from ars.plugin_runtime.l1.renderer import (
    CompiledTemplate,
    ErrorCode,
    L1Renderer,
    RendererError,
    RendererLimits,
)
from ars.plugin_runtime.l1.renderer import supervisor as renderer_supervisor


async def _join_queue_accounting(renderer: L1Renderer) -> None:
    await asyncio.wait_for(renderer._queue.join(), timeout=renderer.limits.wall_time_seconds)


async def _assert_capacity_and_invalid_isolated(
    renderer: L1Renderer, template: CompiledTemplate, concurrency: int
) -> None:
    values = await asyncio.gather(
        *(renderer.render(template, {"value": number}) for number in range(concurrency))
    )
    assert values == [str(number) for number in range(concurrency)]
    with pytest.raises(RendererError) as invalid:
        await renderer.render(template, {"value": float("nan")})
    assert invalid.value.code is ErrorCode.INVALID_CONFIG
    await _join_queue_accounting(renderer)
    assert await renderer.render(template, {"value": "still-valid"}) == "still-valid"
    await _join_queue_accounting(renderer)


def _assert_outcomes(
    outcomes: list[str | BaseException],
    concurrency: int,
    job_ids: dict[int, int],
    expired_ids: set[int],
    first_active_id: int,
) -> None:
    assert len(outcomes) == len(job_ids) == concurrency
    successful: set[int] = set()
    unavailable: set[int] = set()
    for number, result in enumerate(outcomes):
        job_id = job_ids[number]
        if isinstance(result, RendererError):
            assert result.code is ErrorCode.UNAVAILABLE
            unavailable.add(job_id)
        else:
            assert result == str(number)
            successful.add(job_id)
    assert unavailable == expired_ids
    assert successful == set(job_ids.values()) - expired_ids
    assert first_active_id in successful


@pytest.mark.asyncio
async def test_concurrent_requests_are_bounded_and_one_failure_is_isolated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_spawn = renderer_supervisor.spawn_owned_worker
    concurrency = 8
    first_spawn_waiting = asyncio.Event()
    release_first_spawn = asyncio.Event()
    expired = asyncio.Event()
    expired_job_ids: set[int] = set()
    job_ids: dict[int, int] = {}
    jobs: dict[int, Any] = {}
    first_active_job_id = -1

    async def gated_spawn(*args, **kwargs):
        nonlocal first_active_job_id
        if first_active_job_id == -1:
            first_active_job_id = id(renderer._active_job)
            first_spawn_waiting.set()
            await release_first_spawn.wait()
        return await original_spawn(*args, **kwargs)

    capacity_limits = RendererLimits(queue_capacity=concurrency)
    expiry_limits = RendererLimits(queue_capacity=concurrency, queue_wait_seconds=0.05)
    async with L1Renderer(capacity_limits) as renderer:
        template = await renderer.compile("{{ value }}")
        renderer.limits = expiry_limits
        original_expire = renderer._expire_queued
        original_put = renderer._queue.put_nowait

        def observe_put(job) -> None:
            job_id = id(job)
            job_ids[job.request.input_value["value"]] = job_id
            jobs[job_id] = job
            original_put(job)

        def observe_expire(job) -> None:
            original_expire(job)
            for job_id, queued in jobs.items():
                if queued.execution_deadline is None and queued.future.done():
                    expired_job_ids.add(job_id)
            expired.set()

        with monkeypatch.context() as scoped:
            scoped.setattr(renderer_supervisor, "spawn_owned_worker", gated_spawn)
            scoped.setattr(renderer, "_expire_queued", observe_expire)
            scoped.setattr(renderer._queue, "put_nowait", observe_put)
            pending = asyncio.gather(
                *(renderer.render(template, {"value": n}) for n in range(concurrency)),
                return_exceptions=True,
            )
            event_timeout = renderer.limits.queue_wait_seconds + renderer.limits.wall_time_seconds
            await asyncio.wait_for(first_spawn_waiting.wait(), timeout=event_timeout)
            await asyncio.wait_for(expired.wait(), timeout=event_timeout)
            release_first_spawn.set()
            outcome_timeout = renderer.limits.wall_time_seconds + 5.0  # protocol cleanup budget
            outcomes = await asyncio.wait_for(pending, timeout=outcome_timeout)

        await _join_queue_accounting(renderer)
        _assert_outcomes(outcomes, concurrency, job_ids, expired_job_ids, first_active_job_id)
        renderer.limits = capacity_limits
        await _assert_capacity_and_invalid_isolated(renderer, template, concurrency)


@pytest.mark.asyncio
async def test_failure_in_one_supervisor_does_not_poison_another_or_old_template() -> None:
    async with L1Renderer() as healthy, L1Renderer(RendererLimits(output_bytes=32)) as constrained:
        previous = await healthy.compile("{{ stable }}")
        failing = await constrained.compile("{% for value in values %}{{ value }}{% endfor %}")
        with pytest.raises(RendererError):
            await constrained.render(failing, {"values": ["x" * 16] * 8})
        assert await healthy.render(previous, {"stable": "revision-1"}) == "revision-1"
        with pytest.raises(RendererError):
            await constrained.compile("{% include 'forbidden' %}")
        assert await healthy.render(previous, {"stable": "still-revision-1"}) == "still-revision-1"
