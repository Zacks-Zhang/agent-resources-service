from __future__ import annotations

import asyncio

import pytest

from ars.plugin_runtime.l1.renderer import L1Renderer, RendererError, RendererLimits


@pytest.mark.asyncio
async def test_concurrent_requests_are_bounded_and_one_failure_is_isolated() -> None:
    async with L1Renderer(RendererLimits(queue_capacity=8)) as renderer:
        template = await renderer.compile("{{ value }}")
        values = await asyncio.gather(
            *(renderer.render(template, {"value": number}) for number in range(8))
        )
        with pytest.raises(RendererError):
            await renderer.render(template, {"value": float("nan")})
        assert await renderer.render(template, {"value": "still-valid"}) == "still-valid"
    assert values == [str(number) for number in range(8)]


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
