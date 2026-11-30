from __future__ import annotations

import asyncio
import os
import signal
import sys
import unittest
from typing import Any

import pytest
from integration.l1_renderer.support import run_sandbox_probe
from pytest_bdd import given, parsers, then, when

from ars.plugin_runtime.l1.renderer import ErrorCode, L1Renderer, RendererError, RendererLimits


@pytest.fixture
def l1_state() -> dict[str, Any]:
    return {}


@given("an L1 renderer with default limits", target_fixture="l1_renderer")
def default_renderer() -> L1Renderer:
    return L1Renderer(RendererLimits())


@when("a template consumes JSON input")
def render_json_template(l1_renderer: L1Renderer, l1_state: dict[str, Any]) -> None:
    async def run() -> None:
        async with l1_renderer:
            compiled = await l1_renderer.compile("{{ name }} & {{ note }}")
            l1_state["result"] = await l1_renderer.render(
                compiled, {"name": "Ada", "note": "<bounded>"}
            )

    asyncio.run(run())


@then("the rendered result contains the expected escaped values")
def rendered_value(l1_state: dict[str, Any]) -> None:
    assert l1_state["result"] == "Ada & <bounded>"


@given("an L1 renderer with small YAML budgets", target_fixture="l1_renderer")
def small_renderer() -> L1Renderer:
    return L1Renderer(RendererLimits(yaml_depth=3, yaml_aliases=1, yaml_expanded_nodes=5))


@when("YAML exceeds an alias, expansion, or depth budget")
def parse_adversarial(l1_renderer: L1Renderer, l1_state: dict[str, Any]) -> None:
    async def run() -> None:
        async with l1_renderer:
            with pytest.raises(RendererError) as error:
                await l1_renderer.parse_yaml("a: [[[1]]]\n")
            l1_state["error"] = error.value

    asyncio.run(run())


@then("parsing fails as resource exhausted")
def parsing_budget(l1_state: dict[str, Any]) -> None:
    assert l1_state["error"].code is ErrorCode.RESOURCE_EXHAUSTED


@given("an L1 renderer with default limits", target_fixture="l1_renderer")
def ssti_renderer() -> L1Renderer:
    return L1Renderer()


@when("a template attempts Python object access")
def ssti(l1_renderer: L1Renderer, l1_state: dict[str, Any]) -> None:
    async def run() -> None:
        async with l1_renderer:
            with pytest.raises(RendererError) as error:
                await l1_renderer.compile("{{ self.__class__.__mro__ }}")
            l1_state["error"] = error.value

    asyncio.run(run())


@then("compilation fails as invalid config")
def ssti_rejected(l1_state: dict[str, Any]) -> None:
    assert l1_state["error"].code is ErrorCode.INVALID_CONFIG


@given("an L1 renderer with a small output budget", target_fixture="l1_renderer")
def output_renderer() -> L1Renderer:
    return L1Renderer(RendererLimits(output_bytes=64))


@when("a rendered document exceeds the output budget")
def oversized_output(l1_renderer: L1Renderer, l1_state: dict[str, Any]) -> None:
    async def run() -> None:
        async with l1_renderer:
            compiled = await l1_renderer.compile("{% for item in items %}{{ item }}{% endfor %}")
            with pytest.raises(RendererError) as error:
                await l1_renderer.render(compiled, {"items": ["x" * 20] * 8})
            l1_state["error"] = error.value
            l1_state["active"] = l1_renderer._active_process

    asyncio.run(run())


@then("rendering fails as resource exhausted and no worker remains active")
def output_killed(l1_state: dict[str, Any]) -> None:
    assert l1_state["error"].code is ErrorCode.RESOURCE_EXHAUSTED
    assert l1_state["active"] is None


@given("a Linux worker with renderer resource limits")
def linux_worker(l1_state: dict[str, Any]) -> None:
    if os.uname().sysname != "Linux":
        raise unittest.SkipTest("real rlimit/seccomp verification requires Linux")
    l1_state["linux"] = True


@when(parsers.parse("a sandbox probe exceeds {resource} limits"))
def exceed_resource(resource: str, l1_state: dict[str, Any]) -> None:
    l1_state.setdefault("probes", []).append(run_sandbox_probe(resource))


@then("the operating system terminates or rejects the probe")
def probe_terminated(l1_state: dict[str, Any]) -> None:
    assert l1_state["probes"]
    assert all(probe.terminated_or_rejected for probe in l1_state["probes"])


@given("an active L1 render worker", target_fixture="l1_renderer")
def active_renderer() -> L1Renderer:
    return L1Renderer()


@when("the worker process group receives SIGKILL")
def kill_worker(l1_renderer: L1Renderer, l1_state: dict[str, Any]) -> None:
    async def wait_for_process() -> Any:
        for _ in range(200):
            process = l1_renderer._active_process
            if process is not None:
                return process
            await asyncio.sleep(0.01)
        raise AssertionError("worker did not start")

    async def run() -> None:
        async with l1_renderer:
            compiled = await l1_renderer.compile(
                "{% for a in items %}{% for b in items %}{% if b > 999999 %}x{% endif %}"
                "{% endfor %}{% endfor %}"
            )
            render = asyncio.create_task(l1_renderer.render(compiled, {"items": list(range(1000))}))
            process = await wait_for_process()
            os.killpg(process.pid, signal.SIGKILL)
            with pytest.raises(RendererError) as error:
                await render
            l1_state["error"] = error.value

    asyncio.run(run())


@then("the call fails as worker crashed and a new instance still renders")
def worker_crash_isolated(l1_state: dict[str, Any]) -> None:
    assert l1_state["error"].code is ErrorCode.WORKER_CRASHED

    async def check() -> None:
        async with L1Renderer() as renderer:
            compiled = await renderer.compile("{{ value }}")
            assert await renderer.render(compiled, {"value": "ok"}) == "ok"

    asyncio.run(check())


@given("an L1 renderer with one active worker and one queue slot", target_fixture="l1_renderer")
def constrained_renderer() -> L1Renderer:
    return L1Renderer(
        RendererLimits(queue_capacity=1, wall_time_seconds=0.5),
        _worker_command=(
            sys.executable,
            "-I",
            "-m",
            "ars.plugin_runtime.l1.renderer.worker",
            "--self-test",
            "hang",
        ),
    )


@when("more requests contend while the active worker is running")
def queue_contention(l1_renderer: L1Renderer, l1_state: dict[str, Any]) -> None:
    async def run() -> None:
        async with l1_renderer:
            first = asyncio.create_task(l1_renderer.parse_yaml("value: first\n"))
            for _ in range(200):
                if l1_renderer._active_process is not None:
                    break
                await asyncio.sleep(0.01)
            second = asyncio.create_task(l1_renderer.parse_yaml("value: second\n"))
            await asyncio.sleep(0)
            with pytest.raises(RendererError) as error:
                await l1_renderer.parse_yaml("value: third\n")
            l1_state["error"] = error.value
            for task in (first, second):
                with pytest.raises(RendererError):
                    await task

    asyncio.run(run())


@then("excess requests fail as resource exhausted without blocking another renderer")
def queue_backpressure(l1_state: dict[str, Any]) -> None:
    assert l1_state["error"].code is ErrorCode.RESOURCE_EXHAUSTED

    async def check() -> None:
        async with L1Renderer() as renderer:
            compiled = await renderer.compile("{{ value }}")
            assert await renderer.render(compiled, {"value": "isolated"}) == "isolated"

    asyncio.run(check())
