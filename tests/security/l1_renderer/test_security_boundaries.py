from __future__ import annotations

import pytest

from ars.plugin_runtime.l1.renderer import ErrorCode, L1Renderer, RendererError, RendererLimits


@pytest.mark.asyncio
async def test_depth_alias_and_smuggled_python_access_fail_closed() -> None:
    limits = RendererLimits(yaml_depth=4, yaml_aliases=2, yaml_expanded_nodes=20)
    async with L1Renderer(limits) as renderer:
        with pytest.raises(RendererError) as deep:
            await renderer.parse_yaml("a: [[[[1]]]]\n")
        with pytest.raises(RendererError) as merged:
            await renderer.parse_yaml("base: &base {x: 1}\nmerged:\n  <<: *base\n")
        with pytest.raises(RendererError) as ast:
            await renderer.compile("{{ cycler.__init__.__globals__.os.popen('id').read() }}")

    assert deep.value.code is ErrorCode.RESOURCE_EXHAUSTED
    assert merged.value.code is ErrorCode.INVALID_CONFIG
    assert ast.value.code is ErrorCode.INVALID_CONFIG


@pytest.mark.asyncio
async def test_render_output_budget_terminates_worker() -> None:
    limits = RendererLimits(output_bytes=64)
    async with L1Renderer(limits) as renderer:
        compiled = await renderer.compile("{% for item in items %}{{ item }}{% endfor %}")
        with pytest.raises(RendererError) as error:
            await renderer.render(compiled, {"items": ["x" * 20] * 8})
        assert renderer._active_process is None

    assert error.value.code is ErrorCode.RESOURCE_EXHAUSTED
