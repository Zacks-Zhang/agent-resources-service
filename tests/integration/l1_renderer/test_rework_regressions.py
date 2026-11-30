from __future__ import annotations

import asyncio
import gc
import os
import sys
import tracemalloc

import pytest
from integration.l1_renderer.support import run_sandbox_probe

from ars.plugin_runtime.l1.renderer import (
    ErrorCode,
    L1Renderer,
    RendererError,
    RendererLimits,
)

MIB = 1024 * 1024


@pytest.mark.asyncio
async def test_rf01_oversized_text_is_rejected_without_large_host_copy() -> None:
    oversized_yaml = b"a" * (16 * MIB)
    async with L1Renderer() as renderer:
        gc.collect()
        tracemalloc.start()
        with pytest.raises(RendererError) as yaml_error:
            await renderer.parse_yaml(oversized_yaml)
        _, yaml_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        oversized_template = "a" * (8 * MIB)
        gc.collect()
        tracemalloc.start()
        with pytest.raises(RendererError) as template_error:
            await renderer.compile(oversized_template)
        _, template_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

    assert yaml_error.value.code is ErrorCode.RESOURCE_EXHAUSTED
    assert template_error.value.code is ErrorCode.RESOURCE_EXHAUSTED
    assert yaml_peak < 4 * MIB
    assert template_peak < 2 * MIB


@pytest.mark.asyncio
async def test_rf02_amplifying_jinja_operations_are_rejected() -> None:
    async with L1Renderer() as renderer:
        for source in (
            "{{ value * count }}",
            "{{ left ~ right }}",
            "{{ items | join(',') }}",
            "{{ value | replace('a', 'b') }}",
        ):
            with pytest.raises(RendererError) as error:
                await renderer.compile(source)
            assert error.value.code is ErrorCode.INVALID_CONFIG


@pytest.mark.asyncio
async def test_rf05_execution_deadline_starts_after_queue_wait() -> None:
    code = """
import sys
import time
sys.stdin.buffer.read()
time.sleep(0.25)
sys.stdout.write('{"event":"result","value":"ok"}\\n')
sys.stdout.flush()
"""
    renderer = L1Renderer(
        RendererLimits(
            queue_capacity=2,
            queue_wait_seconds=1.0,
            wall_time_seconds=0.3,
        ),
        _worker_command=(sys.executable, "-c", code),
    )
    async with renderer:
        results = await asyncio.gather(
            renderer.parse_yaml("value: first\n"),
            renderer.parse_yaml("value: second\n"),
        )
    assert results == ["ok", "ok"]


@pytest.mark.skipif(os.uname().sysname != "Linux", reason="Linux CPU rlimit evidence")
def test_rf06_cpu_and_memory_probes_report_resource_causes() -> None:
    cpu = run_sandbox_probe("cpu")
    memory = run_sandbox_probe("memory")
    assert cpu.returncode != 0
    assert cpu.resource_error == "cpu"
    assert memory.returncode != 0
    assert memory.resource_error == "memory_exhausted"


@pytest.mark.asyncio
async def test_rf07_only_plain_mapping_merge_key_is_rejected() -> None:
    async with L1Renderer() as renderer:
        parsed = await renderer.parse_yaml("note: '<<'\n'<<': literal\n")
        assert parsed == {"note": "<<", "<<": "literal"}
        with pytest.raises(RendererError) as error:
            await renderer.parse_yaml("base: &base {x: 1}\nmerged:\n  <<: *base\n")
    assert error.value.code is ErrorCode.INVALID_CONFIG


@pytest.mark.asyncio
async def test_rf08_json_validation_is_strict_and_stable() -> None:
    async with L1Renderer() as renderer:
        compiled = await renderer.compile("{{ input }}")
        invalid_values = [
            (1, 2),
            {1: "integer-key"},
            {"nan": float("nan")},
            {"infinity": float("inf")},
        ]
        cyclic: list[object] = []
        cyclic.append(cyclic)
        invalid_values.append(cyclic)
        for value in invalid_values:
            with pytest.raises(RendererError) as error:
                await renderer.render(compiled, value)
            assert error.value.code is ErrorCode.INVALID_CONFIG

        nested: object = None
        for _ in range(10_000):
            nested = [nested]
        with pytest.raises(RendererError) as deep:
            await renderer.render(compiled, nested)
        assert deep.value.code in {
            ErrorCode.INVALID_CONFIG,
            ErrorCode.RESOURCE_EXHAUSTED,
        }


@pytest.mark.asyncio
async def test_rf09_python_method_objects_are_not_exposed() -> None:
    async with L1Renderer() as renderer:
        for source, value in (
            ("{{ input.items }}", {"key": "value"}),
            ("{{ value.upper }}", {"value": "text"}),
            ("{{ value.encode }}", {"value": "text"}),
            ("{% for item in items %}{{ loop.cycle }}{% endfor %}", {"items": [1]}),
        ):
            compiled = await renderer.compile(source)
            with pytest.raises(RendererError) as error:
                await renderer.render(compiled, value)
            assert error.value.code is ErrorCode.INVALID_CONFIG


@pytest.mark.asyncio
async def test_rf10_oversized_yaml_number_is_invalid_config() -> None:
    async with L1Renderer() as renderer:
        with pytest.raises(RendererError) as error:
            await renderer.parse_yaml("value: " + "9" * 5_000 + "\n")
    assert error.value.code is ErrorCode.INVALID_CONFIG


@pytest.mark.asyncio
async def test_empty_yaml_and_template_are_valid_framed_inputs() -> None:
    async with L1Renderer() as renderer:
        assert await renderer.parse_yaml("") is None
        assert await renderer.parse_yaml(b"") is None
        compiled = await renderer.compile("")
        assert await renderer.render(compiled, {}) == ""
