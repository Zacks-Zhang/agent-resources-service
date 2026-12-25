from __future__ import annotations

import asyncio

import pytest

from ars.plugin_runtime.l1.renderer import ErrorCode, L1Renderer, RendererError, RendererLimits
from ars.plugin_runtime.l1.renderer import supervisor as renderer_supervisor


@pytest.mark.asyncio
async def test_concurrent_requests_are_bounded_and_one_failure_is_isolated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_spawn = renderer_supervisor.spawn_owned_worker
    spawn_calls = 0
    concurrency = 8

    async def delayed_spawn(*args, **kwargs):
        nonlocal spawn_calls
        spawn_calls += 1
        # Test-only slowdown exercises the documented queue deadline.
        await asyncio.sleep(0.35)
        return await original_spawn(*args, **kwargs)

    async with L1Renderer(RendererLimits(queue_capacity=concurrency)) as renderer:
        template = await renderer.compile("{{ value }}")
        loop = asyncio.get_running_loop()

        async def render_value(number: int) -> tuple[int, object, float]:
            submitted_at = loop.time()
            try:
                value = await renderer.render(template, {"value": number})
            except RendererError as error:
                return number, error, loop.time() - submitted_at
            return number, value, loop.time() - submitted_at

        with monkeypatch.context() as scoped:
            scoped.setattr(renderer_supervisor, "spawn_owned_worker", delayed_spawn)
            outcomes = await asyncio.gather(
                *(render_value(number) for number in range(concurrency))
            )

        await asyncio.wait_for(renderer._queue.join(), timeout=1)
        assert len(outcomes) == concurrency
        assert spawn_calls > 0
        successful = []
        unavailable = []
        for number, result, elapsed in outcomes:
            if isinstance(result, RendererError):
                assert result.code is ErrorCode.UNAVAILABLE
                assert elapsed >= renderer.limits.queue_wait_seconds
                unavailable.append(number)
            else:
                assert result == str(number)
                successful.append(number)
        assert successful
        assert unavailable

        with pytest.raises(RendererError) as invalid:
            await renderer.render(template, {"value": float("nan")})
        assert invalid.value.code is ErrorCode.INVALID_CONFIG
        await asyncio.wait_for(renderer._queue.join(), timeout=1)
        assert await renderer.render(template, {"value": "still-valid"}) == "still-valid"
        await asyncio.wait_for(renderer._queue.join(), timeout=1)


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
