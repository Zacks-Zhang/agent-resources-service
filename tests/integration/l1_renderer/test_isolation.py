from __future__ import annotations

import asyncio

import pytest

from ars.plugin_runtime.l1.renderer import (
    CompiledTemplate,
    ErrorCode,
    L1Renderer,
    RendererError,
    RendererLimits,
)
from ars.plugin_runtime.l1.renderer import supervisor as renderer_supervisor


async def _outcome(
    renderer: L1Renderer, template: CompiledTemplate, number: int
) -> tuple[int, object]:
    try:
        return number, await renderer.render(template, {"value": number})
    except RendererError as error:
        return number, error


async def _join_queue_accounting(renderer: L1Renderer) -> None:
    await asyncio.wait_for(renderer._queue.join(), timeout=renderer.limits.wall_time_seconds)


def _assert_concurrent_outcomes(
    outcomes: list[tuple[int, object]], *, concurrency: int, expired_jobs: int
) -> None:
    assert len(outcomes) == concurrency
    successful: list[int] = []
    unavailable: list[int] = []
    for number, result in outcomes:
        if isinstance(result, RendererError):
            assert result.code is ErrorCode.UNAVAILABLE
            unavailable.append(number)
        else:
            assert result == str(number)
            successful.append(number)
    assert sorted(successful + unavailable) == list(range(concurrency))
    assert len(unavailable) >= expired_jobs


@pytest.mark.asyncio
async def test_concurrent_requests_are_bounded_and_one_failure_is_isolated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_spawn = renderer_supervisor.spawn_owned_worker
    concurrency = 8
    queue_wait_seconds = 0.05
    first_spawn_waiting = asyncio.Event()
    release_first_spawn = asyncio.Event()
    expired = asyncio.Event()
    spawn_errors = 0
    expired_jobs = 0
    first_spawn_pending = True

    async def gated_spawn(*args, **kwargs):
        nonlocal first_spawn_pending, spawn_errors
        if first_spawn_pending:
            first_spawn_pending = False
            first_spawn_waiting.set()
            await release_first_spawn.wait()
        try:
            return await original_spawn(*args, **kwargs)
        except Exception:
            spawn_errors += 1
            raise

    limits = RendererLimits(queue_capacity=concurrency, queue_wait_seconds=queue_wait_seconds)
    async with L1Renderer(limits) as renderer:
        template = await renderer.compile("{{ value }}")
        original_expire = renderer._expire_queued

        def observe_expire(job) -> None:
            nonlocal expired_jobs
            live = job.queued and not job.future.done()
            original_expire(job)
            if live and job.future.done():
                expired_jobs += 1
                expired.set()

        with monkeypatch.context() as scoped:
            scoped.setattr(renderer_supervisor, "spawn_owned_worker", gated_spawn)
            scoped.setattr(renderer, "_expire_queued", observe_expire)
            pending = asyncio.gather(*(_outcome(renderer, template, n) for n in range(concurrency)))
            event_timeout = renderer.limits.queue_wait_seconds + renderer.limits.wall_time_seconds
            await asyncio.wait_for(first_spawn_waiting.wait(), timeout=event_timeout)
            await asyncio.wait_for(expired.wait(), timeout=event_timeout)
            release_first_spawn.set()
            outcomes = await pending

        await _join_queue_accounting(renderer)
        assert spawn_errors == 0
        assert not first_spawn_pending
        assert expired_jobs > 0
        _assert_concurrent_outcomes(outcomes, concurrency=concurrency, expired_jobs=expired_jobs)

        with pytest.raises(RendererError) as invalid:
            await renderer.render(template, {"value": float("nan")})
        assert invalid.value.code is ErrorCode.INVALID_CONFIG
        await _join_queue_accounting(renderer)
        assert await renderer.render(template, {"value": "still-valid"}) == "still-valid"
        await _join_queue_accounting(renderer)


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
