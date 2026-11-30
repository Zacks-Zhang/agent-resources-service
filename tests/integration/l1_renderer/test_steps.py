from __future__ import annotations

import asyncio
import contextlib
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


@when("YAML applies more aliases than allowed")
def parse_adversarial(l1_renderer: L1Renderer, l1_state: dict[str, Any]) -> None:
    async def run() -> None:
        async with l1_renderer:
            with pytest.raises(RendererError) as error:
                await l1_renderer.parse_yaml("base: &base {x: 1}\nitems: [*base, *base]\n")
            l1_state["error"] = error.value

    asyncio.run(run())


@then("parsing fails as resource exhausted")
def parsing_budget(l1_state: dict[str, Any]) -> None:
    assert l1_state["error"].code is ErrorCode.RESOURCE_EXHAUSTED


@when("YAML exceeds the container depth budget")
def parse_depth_adversarial(l1_state: dict[str, Any]) -> None:
    async def run() -> None:
        async with L1Renderer(
            RendererLimits(yaml_depth=3, yaml_aliases=1, yaml_expanded_nodes=5)
        ) as renderer:
            with pytest.raises(RendererError) as error:
                await renderer.parse_yaml("value: [[[1]]]\n")
            l1_state["error"] = error.value

    asyncio.run(run())


@when("YAML uses a quoted merge marker as a value and key")
def parse_quoted_merge(l1_state: dict[str, Any]) -> None:
    async def run() -> None:
        async with L1Renderer() as renderer:
            l1_state["result"] = await renderer.parse_yaml("note: '<<'\n'<<': literal\n")

    asyncio.run(run())


@then("parsing preserves both quoted strings literally")
def quoted_merge_preserved(l1_state: dict[str, Any]) -> None:
    assert l1_state["result"] == {"note": "<<", "<<": "literal"}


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
    l1_state.setdefault("probes", []).append(run_sandbox_probe(resource.lower()))


@then("each probe reports its specific resource exhausted cause")
def probe_terminated(l1_state: dict[str, Any]) -> None:
    assert l1_state["probes"]
    assert all(probe.terminated_or_rejected for probe in l1_state["probes"])
    assert [probe.resource_error for probe in l1_state["probes"]] == [
        "cpu",
        "memory_exhausted",
    ]


@given("a worker leader that forks a child inheriting stdout and exits")
def leader_child_given(l1_state: dict[str, Any]) -> None:
    l1_state["leader_child_ready"] = True


@when("the renderer deadline expires")
def leader_child_timeout(l1_state: dict[str, Any], tmp_path: Any) -> None:
    child_file = tmp_path / "child.pid"
    code = f"""
import os
import pathlib
import sys
import time
sys.stdin.buffer.readline()
pid = os.fork()
if pid == 0:
    while True:
        time.sleep(1)
pathlib.Path({str(child_file)!r}).write_text(str(pid))
os._exit(0)
"""

    async def run() -> None:
        fd_baseline = _fd_count()
        renderer = L1Renderer(
            RendererLimits(wall_time_seconds=0.3),
            _worker_command=(sys.executable, "-c", code),
        )
        call = asyncio.create_task(renderer.parse_yaml("value: ok\n"))
        leader_pid = 0
        for _ in range(200):
            process = renderer._active_process
            if process is not None:
                leader_pid = process.pid
                break
            await asyncio.sleep(0.01)
        for _ in range(200):
            if child_file.exists():
                break
            await asyncio.sleep(0.01)
        child_pid = int(child_file.read_text())
        with pytest.raises(RendererError) as error:
            await call
        l1_state["leader_pid"] = leader_pid
        l1_state["child_pid"] = child_pid
        l1_state["error"] = error.value
        l1_state["fd_baseline"] = fd_baseline
        l1_state["fd_after"] = _fd_count()
        l1_state["child_alive"] = _pid_exists(child_pid)
        l1_state["group_alive"] = _group_exists(leader_pid)
        await renderer.close()

    asyncio.run(run())


@then("the descendant and process group are gone")
def leader_child_cleaned(l1_state: dict[str, Any]) -> None:
    try:
        assert l1_state["error"].code is ErrorCode.TIMEOUT
        assert not l1_state["child_alive"]
        assert not l1_state["group_alive"]
        assert l1_state["fd_after"] == l1_state["fd_baseline"]
    finally:
        if _group_exists(l1_state["leader_pid"]):
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(l1_state["leader_pid"], signal.SIGKILL)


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


@when("a template requests multiplication or an amplifying filter")
def amplifying_template(l1_state: dict[str, Any]) -> None:
    async def run() -> None:
        async with L1Renderer() as renderer:
            l1_state["compiled"] = []
            for source in (
                "{{ value * count }}",
                "{{ items | join(',') }}",
                "{{ value | replace('a', 'b') }}",
            ):
                try:
                    await renderer.compile(source)
                except RendererError:
                    continue
                l1_state["compiled"].append(source)

    asyncio.run(run())


@then("the amplifying constructs are rejected as invalid config")
def amplifying_rejected(l1_state: dict[str, Any]) -> None:
    assert l1_state["compiled"] == []


@given("a Linux sandbox initializer that cannot install required controls")
def sandbox_failure_given(l1_state: dict[str, Any]) -> None:
    code = """
import sys
from ars.plugin_runtime.l1.renderer import sandbox, worker
sandbox.platform.system = lambda: "Linux"
worker.initialize_worker_sandbox = lambda limits: sandbox.SandboxCapabilities(
    platform="Linux",
    machine="aarch64",
    rlimits=False,
    address_space_limit=False,
    cpu_limit=False,
    no_new_privs=False,
    seccomp=False,
    private_tmp=False,
    read_only_root=False,
    network_isolation=False,
    process_isolation=False,
    file_open_after_init_blocked=False,
)
raise SystemExit(worker.main())
"""
    l1_state["worker_command"] = (sys.executable, "-c", code)


@when("a parse request reaches the worker")
def sandbox_failure_request(l1_state: dict[str, Any]) -> None:
    async def run() -> None:
        async with L1Renderer(_worker_command=l1_state["worker_command"]) as renderer:
            try:
                l1_state["result"] = await renderer.parse_yaml("value: should-not-run\n")
            except RendererError as error:
                l1_state["error"] = error

    asyncio.run(run())


@then("the worker returns unavailable without executing the operation")
def sandbox_failure_rejected(l1_state: dict[str, Any]) -> None:
    assert l1_state["error"].code is ErrorCode.UNAVAILABLE
    assert "result" not in l1_state


def _pid_exists(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _group_exists(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _fd_count() -> int:
    path = "/proc/self/fd" if os.path.exists("/proc/self/fd") else "/dev/fd"
    return len(os.listdir(path))
