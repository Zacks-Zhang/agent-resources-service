from __future__ import annotations

from typing import Any, cast

import pytest

from ars.plugin_runtime.l1.renderer import (
    ErrorCode,
    L1Renderer,
    RendererError,
    RendererLimits,
)

LOWERED_OUTPUT_BYTES = 4096


@pytest.mark.asyncio
async def test_parse_compile_and_render_use_public_supervisor_api() -> None:
    async with L1Renderer(RendererLimits()) as renderer:
        parsed = await renderer.parse_yaml("name: Ada\nroles: [admin]\n")
        compiled = await renderer.compile(
            "{{ name }}: {% for role in roles %}{{ role }}"
            "{% if not loop.last %},{% endif %}{% endfor %}"
        )
        rendered = await renderer.render(compiled, parsed)

    assert parsed == {"name": "Ada", "roles": ["admin"]}
    assert rendered == "Ada: admin"
    assert "Ada" not in repr(compiled)


def test_limits_can_only_be_lowered() -> None:
    limits = RendererLimits(output_bytes=LOWERED_OUTPUT_BYTES)
    assert limits.output_bytes == LOWERED_OUTPUT_BYTES
    with pytest.raises(ValueError):
        RendererLimits(yaml_bytes=256 * 1024 + 1)


@pytest.mark.asyncio
async def test_invalid_text_encoding_and_non_text_inputs_are_sanitized() -> None:
    renderer = L1Renderer()
    operations = [
        renderer.parse_yaml(b"\xff"),
        renderer.parse_yaml("\ud800"),
        renderer.parse_yaml(cast(Any, 1)),
        renderer.compile("\ud800"),
        renderer.compile(cast(Any, 1)),
    ]
    for operation in operations:
        with pytest.raises(RendererError) as error:
            await operation
        assert error.value.code is ErrorCode.INVALID_CONFIG


@pytest.mark.asyncio
async def test_yaml_byte_budget_is_checked_before_spawn() -> None:
    renderer = L1Renderer(RendererLimits(yaml_bytes=4))
    with pytest.raises(RendererError) as error:
        await renderer.parse_yaml("value")
    assert error.value.code is ErrorCode.RESOURCE_EXHAUSTED
