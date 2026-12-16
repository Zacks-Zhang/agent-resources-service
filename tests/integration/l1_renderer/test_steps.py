from __future__ import annotations

import asyncio
import contextlib
import io
import os
import resource
import signal
import stat
import sys
import time
import unittest
from dataclasses import replace
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from typing import Any, cast

import pytest
from integration.l1_renderer.ci_adapter import github_actions_without_real_reaper
from integration.l1_renderer.support import run_nonroot_launcher_probe, run_sandbox_probe
from pytest_bdd import given, parsers, then, when

from ars.plugin_runtime.l1.renderer import (
    ErrorCode,
    L1Renderer,
    RendererError,
    RendererLimits,
    identity_monitor,
    ipc,
    launcher,
    sandbox,
    supervisor,
)
from ars.plugin_runtime.l1.renderer import process_group as group_module
from ars.plugin_runtime.l1.renderer import reaper as reaper_module
from ars.plugin_runtime.l1.renderer.models import CompiledTemplate, template_digest
from ars.plugin_runtime.l1.renderer.reaper import detect_pid1_reaper
from ars.plugin_runtime.l1.renderer.request import (
    MAX_CHUNK_BYTES,
    RendererRequest,
    read_request,
    write_request,
)
from ars.plugin_runtime.l1.renderer.supervisor import _Job

_STRICT_NOFILE_SOFT = 8
_NONROOT_ID = 1000
_MIN_HEARTBEATS = 2
_MIN_SCAN_HEARTBEATS = 20
_MAX_SCAN_GAP_SECONDS = 0.05
_MAX_SCAN_WAIT_SECONDS = 0.8
_MAX_DENSE_JSON_PARTS = 130
_DENSE_JSON_INTEGERS = 524_287


@pytest.fixture
def l1_state() -> dict[str, Any]:
    return {}


def _is_renderer_worker_spawn(
    args: tuple[object, ...],
    worker_command: tuple[str, ...] | None,
) -> bool:
    is_namespace_scan = args[: len(group_module.NAMESPACE_SCAN_COMMAND)] == (
        group_module.NAMESPACE_SCAN_COMMAND
    )
    if worker_command is None:
        return not is_namespace_scan
    return args[: len(worker_command)] == worker_command


@given("an L1 renderer with default limits", target_fixture="l1_renderer")
def default_renderer() -> L1Renderer:
    return L1Renderer(RendererLimits())


@when("a template consumes JSON input")
def render_json_template(l1_renderer: L1Renderer, l1_state: dict[str, Any]) -> None:
    async def run() -> None:
        async with l1_renderer:
            compiled = await l1_renderer.compile("{{ name }} & {{ note }}")
            l1_state["result"] = await l1_renderer.render(
                compiled,
                {"name": "Ada", "note": "<bounded>", "self": "legal-json-key"},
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


@when("YAML expands aliases beyond the Python recursion depth")
def parse_expanded_alias_recursion(l1_renderer: L1Renderer, l1_state: dict[str, Any]) -> None:
    source = "".join(
        f"l{layer}: &l{layer} " + "[" * 31 + (f"*l{layer - 1}" if layer else "0") + "]" * 31 + "\n"
        for layer in range(127)
    )
    l1_state["fd_baseline"] = _fd_count()

    async def run() -> None:
        async with l1_renderer:
            with pytest.raises(RendererError) as error:
                await l1_renderer.parse_yaml(source)
            l1_state["error"] = error.value
            l1_state["active_process"] = l1_renderer._active_process
            l1_state["active_job"] = l1_renderer._active_job
            l1_state["cleanup_state"] = l1_renderer._cleanup_state
        l1_state["consumer_task"] = l1_renderer._consumer_task
        l1_state["shutdown_task"] = l1_renderer._shutdown_task

    asyncio.run(run())


@then("parsing fails as resource exhausted and renderer resources are clean")
def expanded_alias_budget(l1_state: dict[str, Any]) -> None:
    assert l1_state["error"].code is ErrorCode.RESOURCE_EXHAUSTED
    assert l1_state["active_process"] is None
    assert l1_state["active_job"] is None
    assert l1_state["cleanup_state"] is None
    assert l1_state["consumer_task"] is None
    assert l1_state["shutdown_task"] is None
    assert _fd_count() == l1_state["fd_baseline"]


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


@given("a Linux runtime with a verified PID1 reaper")
def verified_pid1_reaper(l1_state: dict[str, Any]) -> None:
    if os.uname().sysname != "Linux":
        raise unittest.SkipTest("Linux PID1 reaper verification")
    if github_actions_without_real_reaper():
        raise unittest.SkipTest(
            "GitHub-host PID1 is not a production reaper; use explicit Docker --init"
        )
    name = _pid1_reaper_name()
    assert name in reaper_module.KNOWN_PID1_REAPERS
    l1_state["pid1_reaper"] = name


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
target = pathlib.Path({str(child_file)!r})
ready = target.with_suffix(".tmp")
ready.write_text(str(pid))
ready.replace(target)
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
worker.initialize_worker_sandbox = lambda limits, **kwargs: sandbox.SandboxCapabilities(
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
    pid1_reaper=False,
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


def _pid1_reaper_name() -> str:
    capability = detect_pid1_reaper()
    return capability.matched_reaper or capability.pid1_comm


def _fd_count() -> int:
    path = "/proc/self/fd" if os.path.exists("/proc/self/fd") else "/dev/fd"
    return len(os.listdir(path))


class _MemoryWriter:
    def __init__(self) -> None:
        self.data = io.BytesIO()

    def write(self, data: bytes, /) -> None:
        self.data.write(data)

    async def drain(self) -> None:
        pass

    def close(self) -> None:
        pass


def _written_parts(
    request: RendererRequest,
    limits: RendererLimits,
) -> list[tuple[bytes, bytes]]:
    writer = _MemoryWriter()
    asyncio.run(write_request(writer, request, limits))
    stream = io.BytesIO(writer.data.getvalue())
    stream.readline()
    parts: list[tuple[bytes, bytes]] = []
    while True:
        line = stream.readline()
        if line == b"Z\n":
            return parts
        part, size_text = line[:-1].split(b" ", 1)
        size = int(size_text)
        payload = stream.read(size)
        assert len(payload) == size
        parts.append((part, payload))


@given("an L1 renderer with a one KiB output budget", target_fixture="l1_renderer")
def filter_block_renderer() -> L1Renderer:
    return L1Renderer(RendererLimits(output_bytes=1024))


@when("a filter block wraps a high-cardinality loop")
def compile_filter_block(l1_renderer: L1Renderer, l1_state: dict[str, Any]) -> None:
    async def run() -> None:
        async with l1_renderer:
            try:
                await l1_renderer.compile(
                    "{% filter string %}{% for item in items %}"
                    + "x" * 400
                    + "{% endfor %}{% endfilter %}"
                )
            except RendererError as error:
                l1_state["error"] = error
            else:
                l1_state["filter_compiled"] = True

    asyncio.run(run())


@then("compilation fails as invalid config before render")
def filter_block_rejected(l1_state: dict[str, Any]) -> None:
    assert not l1_state.get("filter_compiled", False)
    assert l1_state["error"].code is ErrorCode.INVALID_CONFIG


@given("a request writer that records source and JSON parts")
def part_writer_given(l1_state: dict[str, Any]) -> None:
    l1_state["parts"] = []


@when("legal non-ASCII source and escaped control-character JSON are written")
def write_boundary_parts(l1_state: dict[str, Any]) -> None:
    source = "a" * 8191 + "é"
    control_data = "\x01" * 2048
    template = "{{ data }}"
    limits = RendererLimits()
    requests = [
        RendererRequest("parse_yaml", source=source),
        RendererRequest("compile", source=source),
        RendererRequest(
            "render",
            source=template,
            digest="sha256:" + "a" * 64,
            input_value={"data": control_data},
        ),
    ]
    for request in requests:
        l1_state["parts"].extend(_written_parts(request, limits))

    async def run() -> None:
        async with L1Renderer() as renderer:
            l1_state["parsed"] = await renderer.parse_yaml(source)
            compiled = await renderer.compile(source)
            l1_state["compiled_source"] = await renderer.render(compiled, {})
            bound = await renderer.compile(template)
            l1_state["control_result"] = await renderer.render(
                bound,
                {"data": control_data},
            )

    asyncio.run(run())


@then("every source or JSON payload part is at most eight KiB")
def payload_parts_bounded(l1_state: dict[str, Any]) -> None:
    assert l1_state["parts"]
    invalid = [
        (part, len(payload))
        for part, payload in l1_state["parts"]
        if part not in {b"S", b"I"} or len(payload) > MAX_CHUNK_BYTES
    ]
    assert not invalid, invalid


@then("the Unicode source and control-character render result are preserved")
def boundary_payload_preserved(l1_state: dict[str, Any]) -> None:
    source = "a" * 8191 + "é"
    assert l1_state["parsed"] == source
    assert l1_state["compiled_source"] == source
    assert l1_state["control_result"] == "\x01" * 2048


@given("a Jinja expression depth boundary")
def jinja_depth_given(l1_state: dict[str, Any]) -> None:
    shallow_depth = 50
    deep_depth = 75
    expected_deep_bytes = 157
    l1_state["shallow"] = "{{ " + "(" * shallow_depth + "x" + ")" * shallow_depth + " }}"
    l1_state["deep"] = "{{ " + "(" * deep_depth + "x" + ")" * deep_depth + " }}"
    assert len(l1_state["deep"]) == expected_deep_bytes


@when("expressions with 50 and 75 parenthesis pairs are compiled")
def compile_depth_boundary(l1_state: dict[str, Any]) -> None:
    async def run() -> None:
        async with L1Renderer() as renderer:
            l1_state["shallow_compiled"] = await renderer.compile(l1_state["shallow"])
            try:
                await renderer.compile(l1_state["deep"])
            except RendererError as error:
                l1_state["depth_error"] = error
            else:
                l1_state["deep_compiled"] = True

    asyncio.run(run())


@then("the 50-level expression compiles and the 75-level expression is invalid config")
def depth_boundary_result(l1_state: dict[str, Any]) -> None:
    assert l1_state["shallow_compiled"] is not None
    assert not l1_state.get("deep_compiled", False)
    assert l1_state["depth_error"].code is ErrorCode.INVALID_CONFIG


@given("a Linux runtime without a verified PID1 reaper")
def missing_pid1_reaper(l1_state: dict[str, Any]) -> None:
    if os.uname().sysname != "Linux":
        raise unittest.SkipTest("Linux PID1 reaper missing path")
    if github_actions_without_real_reaper():
        raise unittest.SkipTest(
            "GitHub-host no-init behavior requires an explicit no-init container"
        )
    expected = os.environ.get("ARS_EXPECT_PID1_REAPER")
    name = _pid1_reaper_name()
    if name in reaper_module.KNOWN_PID1_REAPERS:
        raise unittest.SkipTest("Linux runtime has a known PID1 reaper")
    assert expected == "missing"
    l1_state["pid1_reaper"] = name


@when("a marker worker request is submitted")
def marker_worker_request(l1_state: dict[str, Any], tmp_path: Any) -> None:
    marker = tmp_path / "worker-ran"
    code = f"""
import pathlib
import sys
pathlib.Path({str(marker)!r}).write_text("ran")
sys.stdin.buffer.read()
sys.stdout.write('{{"event":"result","value":"unexpected"}}\\n')
sys.stdout.flush()
"""
    l1_state["marker"] = marker
    l1_state["fd_baseline"] = _fd_count()

    async def run() -> None:
        renderer = L1Renderer(_worker_command=(sys.executable, "-c", code))
        try:
            l1_state["result"] = await renderer.parse_yaml("value: must-not-run\n")
        except RendererError as error:
            l1_state["error"] = error
        for _ in range(2):
            try:
                await renderer.close()
            except Exception as error:
                l1_state.setdefault("close_errors", []).append(error)

    asyncio.run(run())
    l1_state["fd_after"] = _fd_count()


@then("the request is unavailable before the marker worker can run")
def marker_worker_unavailable(l1_state: dict[str, Any]) -> None:
    assert "result" not in l1_state
    assert l1_state["error"].code is ErrorCode.UNAVAILABLE
    assert not l1_state["marker"].exists()


@then("the marker remains absent with the FD baseline restored and close remains idempotent")
def marker_worker_resources_clean(l1_state: dict[str, Any]) -> None:
    assert not l1_state["marker"].exists()
    assert l1_state["fd_after"] == l1_state["fd_baseline"]
    assert not l1_state.get("close_errors")


class _SpoofedPid1Path:
    def __init__(self, value: str) -> None:
        self.value = value

    @property
    def name(self) -> str:
        return PurePosixPath(self.value).name

    def read_text(self) -> str:
        assert self.value == "/proc/1/comm"
        return "init\n"

    def read_bytes(self) -> bytes:
        assert self.value == "/proc/1/cmdline"
        return b"/usr/local/bin/python\0-c\0spoof\0"

    def resolve(self, *, strict: bool = False) -> _SpoofedPid1Path:
        del strict
        if self.value == "/proc/1/exe":
            return _SpoofedPid1Path("/usr/local/bin/python3.12")
        return self

    def stat(self) -> Any:
        return SimpleNamespace(
            st_mode=stat.S_IFREG | 0o755,
            st_uid=0,
            st_dev=10,
            st_ino=20,
        )


@given("a Linux PID1 process whose mutable name claims init but whose executable is Python")
def spoofed_pid1_given(monkeypatch: pytest.MonkeyPatch) -> None:
    if github_actions_without_real_reaper():
        raise unittest.SkipTest(
            "GitHub-host no-init behavior requires an explicit no-init container"
        )
    monkeypatch.setattr(reaper_module.platform, "system", lambda: "Linux")
    monkeypatch.setattr(supervisor.platform, "system", lambda: "Linux")
    monkeypatch.setattr(reaper_module, "Path", _SpoofedPid1Path)
    monkeypatch.setattr(reaper_module, "pid_namespace_inode", lambda: 30)
    monkeypatch.setattr(reaper_module, "pid1_starttime", lambda: 40)


def _queue_renderer() -> L1Renderer:
    worker = (
        sys.executable,
        "-c",
        "import sys,time; sys.stdin.buffer.readline(); time.sleep(1.0); "
        'sys.stdout.write(\'{"event":"result","value":"ok"}\\n\'); '
        "sys.stdout.flush()",
    )
    return L1Renderer(
        RendererLimits(queue_capacity=1, queue_wait_seconds=0.75, wall_time_seconds=1.5),
        _worker_command=worker,
    )


@given(
    "an L1 renderer with one active worker and a short queue deadline",
    target_fixture="l1_renderers",
)
def short_queue_renderers() -> list[tuple[str, L1Renderer]]:
    return [("expired", _queue_renderer()), ("cancelled", _queue_renderer())]


@when("a queued request expires or is cancelled before admission")
def release_inactive_queue_slot(
    l1_renderers: list[tuple[str, L1Renderer]],
    l1_state: dict[str, Any],
) -> None:
    async def exercise(disposition: str, renderer: L1Renderer) -> dict[str, object]:
        first = asyncio.create_task(renderer.parse_yaml("value: first\n"))
        for _ in range(200):
            if renderer._active_process is not None:
                break
            await asyncio.sleep(0.01)
        inactive = asyncio.create_task(renderer.parse_yaml("value: inactive\n"))
        await asyncio.sleep(0)
        if disposition == "expired":
            with pytest.raises(RendererError) as expired:
                await asyncio.wait_for(inactive, timeout=1.0)
            assert expired.value.code is ErrorCode.UNAVAILABLE
        else:
            inactive.cancel()
            with pytest.raises(asyncio.CancelledError):
                await inactive
            await asyncio.sleep(0.45)
        assert renderer._queue.qsize() == 0
        assert await asyncio.wait_for(first, timeout=1.5) == "ok"
        replacement = asyncio.create_task(renderer.parse_yaml("value: replacement\n"))
        error: ErrorCode | None = None
        result: object = None
        try:
            result = await asyncio.wait_for(replacement, timeout=2.0)
        except RendererError as caught:
            error = caught.code
        finally:
            await renderer.close()
            await asyncio.gather(first, inactive, replacement, return_exceptions=True)
        return {"error": error, "result": result, "queue_size": renderer._queue.qsize()}

    async def run() -> list[dict[str, object]]:
        return [await exercise(disposition, renderer) for disposition, renderer in l1_renderers]

    l1_state["queue_results"] = asyncio.run(run())


@then("another eligible request uses the released queue capacity")
def inactive_queue_slot_reused(l1_state: dict[str, Any]) -> None:
    assert l1_state["queue_results"] == [
        {"error": None, "result": "ok", "queue_size": 0},
        {"error": None, "result": "ok", "queue_size": 0},
    ]


@given("inherited soft limits are stricter than renderer caps")
def stricter_inherited_limits(
    monkeypatch: pytest.MonkeyPatch,
    l1_state: dict[str, Any],
) -> None:
    address_kind = getattr(resource, "RLIMIT_AS", 1024)
    if not hasattr(resource, "RLIMIT_AS"):
        monkeypatch.setattr(resource, "RLIMIT_AS", address_kind, raising=False)
    values = {
        resource.RLIMIT_CPU: (1, 2),
        resource.RLIMIT_FSIZE: (512 * 1024, 2 * 1024 * 1024),
        resource.RLIMIT_NOFILE: (_STRICT_NOFILE_SOFT, 64),
        address_kind: (64 * 1024 * 1024, 256 * 1024 * 1024),
    }
    monkeypatch.setattr(sandbox.platform, "system", lambda: "Linux")
    monkeypatch.setattr(sandbox.resource, "getrlimit", values.__getitem__)
    monkeypatch.setattr(
        sandbox.resource,
        "setrlimit",
        values.__setitem__,
    )
    l1_state["rlimit_values"] = values


@when("the renderer applies its resource limits")
def apply_inherited_limits(l1_state: dict[str, Any]) -> None:
    sandbox.apply_resource_limits(RendererLimits())
    l1_state["rlimits_applied"] = True


@then("every inherited soft limit remains unchanged")
def inherited_soft_limits_preserved(l1_state: dict[str, Any]) -> None:
    assert l1_state["rlimits_applied"] is True
    values = l1_state["rlimit_values"]
    assert values[resource.RLIMIT_CPU][0] == 1
    assert values[resource.RLIMIT_FSIZE][0] == 512 * 1024
    assert values[resource.RLIMIT_NOFILE][0] == _STRICT_NOFILE_SOFT
    assert values[resource.RLIMIT_AS][0] == 64 * 1024 * 1024


@given("a direct renderer execution job without an execution deadline")
def deadline_probe_job(monkeypatch: pytest.MonkeyPatch, l1_state: dict[str, Any]) -> None:
    original_spawn = asyncio.create_subprocess_exec
    spawn_calls = 0

    async def recording_spawn(*args: object, **kwargs: object) -> object:
        nonlocal spawn_calls
        spawn_calls += 1
        return await cast(Any, original_spawn)(*args, **kwargs)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", recording_spawn)

    async def run() -> None:
        renderer = L1Renderer(_worker_command=(sys.executable, "-c", "import time; time.sleep(30)"))
        loop = asyncio.get_running_loop()
        job = _Job(
            request=RendererRequest("parse_yaml", source="value: ok\n"),
            future=loop.create_future(),
            queue_deadline=loop.time() + 1,
        )
        baseline_tasks = set(asyncio.all_tasks())
        baseline_fds = _fd_count()
        observed: dict[str, object] = {}
        try:
            with pytest.raises(RendererError) as error:
                await renderer._execute(job)
            observed.update(
                code=error.value.code,
                active_process=renderer._active_process,
                leaked_tasks=[task for task in asyncio.all_tasks() if task not in baseline_tasks],
                fd_delta=_fd_count() - baseline_fds,
            )
        finally:
            await renderer.close()
        l1_state["deadline_observation"] = observed

    asyncio.run(run())
    l1_state["deadline_spawn_calls"] = spawn_calls


@when("the supervisor attempts execution")
def missing_deadline_execution(l1_state: dict[str, Any]) -> None:
    assert l1_state["deadline_observation"]["code"] is ErrorCode.WORKER_CRASHED


@then("execution fails before spawning and leaves no process, task, or pipe behind")
def missing_deadline_clean(l1_state: dict[str, Any]) -> None:
    observed = l1_state["deadline_observation"]
    assert l1_state["deadline_spawn_calls"] == 0
    assert observed["active_process"] is None
    assert observed["leaked_tasks"] == []
    assert observed["fd_delta"] == 0


@given("PID1 identity revalidation crosses a short execution deadline")
def slow_revalidation_crosses_deadline(l1_state: dict[str, Any]) -> None:
    l1_state["revalidation_probe"] = {
        "revalidation_seconds": 0.08,
        "wall_time_seconds": 0.02,
        "worker_command": (sys.executable, "-c", "import time; time.sleep(30)"),
    }


@given("PID1 identity revalidation finishes before the execution deadline")
def slow_revalidation_finishes_before_deadline(l1_state: dict[str, Any]) -> None:
    l1_state["revalidation_probe"] = {
        "revalidation_seconds": 0.01,
        "wall_time_seconds": 2.0,
        "worker_command": None,
    }


@when("the admitted renderer job attempts execution")
def run_admitted_job_after_revalidation(
    monkeypatch: pytest.MonkeyPatch,
    l1_state: dict[str, Any],
) -> None:
    probe = l1_state["revalidation_probe"]
    revalidation_seconds = probe["revalidation_seconds"]
    wall_time_seconds = probe["wall_time_seconds"]
    worker_command = probe["worker_command"]
    original_spawn = asyncio.create_subprocess_exec
    spawn_calls = 0

    async def recording_spawn(*args: object, **kwargs: object) -> object:
        nonlocal spawn_calls
        if _is_renderer_worker_spawn(tuple(args), worker_command):
            spawn_calls += 1
        return await cast(Any, original_spawn)(*args, **kwargs)

    def slow_identity_verification(
        cached: object,
        detector: object | None = None,
    ) -> bool:
        del cached, detector
        time.sleep(revalidation_seconds)
        return True

    monkeypatch.setattr(supervisor.platform, "system", lambda: "Linux")
    monkeypatch.setattr(
        supervisor,
        "detect_pid1_reaper",
        lambda: reaper_module.Pid1ReaperCapability(
            True,
            True,
            "test-init",
            "test-init",
            "/usr/bin/test-init",
            10,
            20,
            0o100755,
            0,
            30,
            40,
            readiness_nonce="0" * 32,
        ),
    )
    monkeypatch.setattr(supervisor, "verify_pid1_reaper_identity", slow_identity_verification)
    monkeypatch.setattr(supervisor.asyncio, "create_subprocess_exec", recording_spawn)

    async def run() -> None:
        renderer = L1Renderer(
            RendererLimits(wall_time_seconds=wall_time_seconds),
            _worker_command=worker_command,
        )
        loop = asyncio.get_running_loop()
        job = _Job(
            request=RendererRequest("parse_yaml", source="value: ok\n"),
            future=loop.create_future(),
            queue_deadline=loop.time() + 3,
        )
        baseline_tasks = set(asyncio.all_tasks())
        baseline_fds = _fd_count()
        observed: dict[str, object] = {}
        heartbeat_ticks = 0
        stop_heartbeat = asyncio.Event()

        async def heartbeat() -> None:
            nonlocal heartbeat_ticks
            while not stop_heartbeat.is_set():
                heartbeat_ticks += 1
                await asyncio.sleep(0.002)

        heartbeat_task = asyncio.create_task(heartbeat())
        try:
            await renderer._run_admitted_job(job)
            try:
                observed["result"] = job.future.result()
            except RendererError as error:
                observed["code"] = error.code
            observed.update(
                active_process=renderer._active_process,
                leaked_tasks=[
                    task
                    for task in asyncio.all_tasks()
                    if task not in baseline_tasks and task is not heartbeat_task
                ],
                fd_delta=_fd_count() - baseline_fds,
                heartbeat_ticks=heartbeat_ticks,
            )
        finally:
            stop_heartbeat.set()
            await heartbeat_task
            await renderer.close()
        l1_state["revalidation_observation"] = observed

    asyncio.run(run())
    l1_state["revalidation_spawn_calls"] = spawn_calls


@then("unrelated coroutines stay responsive while execution times out before spawning")
def slow_revalidation_is_zero_spawn(l1_state: dict[str, Any]) -> None:
    observed = l1_state["revalidation_observation"]
    assert observed["code"] is ErrorCode.TIMEOUT
    assert l1_state["revalidation_spawn_calls"] == 0
    assert observed["active_process"] is None
    assert observed["leaked_tasks"] == []
    assert observed["fd_delta"] == 0
    assert cast(int, observed["heartbeat_ticks"]) > 0


@then("no process, task, pipe, or FD remains after the timeout")
def slow_revalidation_left_no_resources(l1_state: dict[str, Any]) -> None:
    observed = l1_state["revalidation_observation"]
    assert l1_state["revalidation_spawn_calls"] == 0
    assert observed["active_process"] is None
    assert observed["leaked_tasks"] == []
    assert observed["fd_delta"] == 0


@then("the admitted renderer job returns its parse result")
def revalidation_before_deadline_succeeds(l1_state: dict[str, Any]) -> None:
    observed = l1_state["revalidation_observation"]
    assert observed["result"] == {"value": "ok"}
    assert l1_state["revalidation_spawn_calls"] == 1
    assert observed["active_process"] is None
    assert observed["leaked_tasks"] == []
    assert observed["fd_delta"] == 0


@given("root Linux PID1 and a launcher target UID 1000 GID 1000")
def trusted_launcher_context(l1_state: dict[str, Any]) -> None:
    if github_actions_without_real_reaper():
        raise unittest.SkipTest("real root PID1 is unavailable on GitHub-hosted Linux")
    l1_state["launcher_target"] = {"uid": 1000, "gid": 1000}


@when("the trusted launcher starts a renderer service")
def run_trusted_launcher(l1_state: dict[str, Any]) -> None:
    if os.uname().sysname != "Linux" or os.geteuid() != 0:
        raise unittest.SkipTest("root Linux PID1 and launcher capabilities are required")
    target = l1_state["launcher_target"]
    l1_state["launcher_report"] = run_nonroot_launcher_probe(
        uid=target["uid"],
        gid=target["gid"],
    )


@then("the non-root service parses YAML with a launcher-bound identity and no child remains")
def trusted_launcher_succeeds(l1_state: dict[str, Any]) -> None:
    report = l1_state["launcher_report"]
    capability = report["capability"]
    assert report["uid"] == _NONROOT_ID
    assert report["gid"] == _NONROOT_ID
    assert report["groups"] == []
    assert report["result"] == {"value": "nonroot"}
    assert report["error"] is None
    assert report["children_before"] == []
    assert report["children_after"] == []
    assert capability["ready"] is True
    assert capability["source"] == "trusted-launcher"


@given("a trusted launcher identity monitor bound to docker-init")
def trusted_monitor_context(l1_state: dict[str, Any]) -> None:
    l1_state["expected_monitor_identity"] = reaper_module.Pid1ReaperCapability(
        required=True,
        ready=True,
        pid1_comm="docker-init",
        matched_reaper="docker-init",
        executable_path="/usr/sbin/docker-init",
        device=10,
        inode=20,
        mode=0o100755,
        uid=0,
        pid_namespace_inode=30,
        pid1_starttime=40,
        source="proc",
        readiness_nonce="0" * 32,
        monitor_socket_name=identity_monitor.socket_name("0" * 32),
    )


@when("PID1 changes executable identity without changing namespace or starttime")
def trusted_monitor_exec_change(l1_state: dict[str, Any]) -> None:
    expected = l1_state["expected_monitor_identity"]
    l1_state["monitor_response"] = identity_monitor.response_for(
        replace(expected, inode=expected.inode + 1),
        expected,
        b"ready\n",
    )


@then("the launcher monitor rejects the cached identity as unavailable")
def trusted_monitor_fails_closed(l1_state: dict[str, Any]) -> None:
    assert l1_state["monitor_response"] == b"UNAVAILABLE\n"


@given("a renderer consumer owns cleanup while PGID 4242 remains reused")
def continuously_reused_group_context(l1_state: dict[str, Any]) -> None:
    l1_state["continuous_reuse_probe"] = True


@when("concurrent and repeated close calls wait for consumer cleanup")
def concurrent_reused_group_close(
    monkeypatch: pytest.MonkeyPatch,
    l1_state: dict[str, Any],
) -> None:
    assert l1_state["continuous_reuse_probe"] is True
    stale_calls: list[tuple[int, int]] = []

    async def run() -> None:
        renderer = L1Renderer()
        loop = asyncio.get_running_loop()
        job = _Job(
            request=RendererRequest("parse_yaml", source="value: ok\n"),
            future=loop.create_future(),
            queue_deadline=loop.time() + 1,
            execution_deadline=loop.time() + 1,
        )
        renderer._active_job = job
        renderer._active_process = cast(Any, SimpleNamespace(pid=4242))

        async def consumer_owns_cleanup() -> None:
            await asyncio.sleep(0)
            renderer._active_process = None
            renderer._active_job = None

        def stale_kill(pgid: int, sig: int) -> None:
            stale_calls.append((pgid, sig))

        renderer._consumer_task = asyncio.create_task(consumer_owns_cleanup())
        monkeypatch.setattr(group_module.os, "killpg", stale_kill)
        first = asyncio.create_task(renderer.close())
        second = asyncio.create_task(renderer.close())
        await asyncio.gather(first, second)
        await renderer.close()
        with pytest.raises(RendererError) as rejected:
            await job.future
        l1_state["continuous_reuse_error"] = rejected.value.code
        l1_state["continuous_reuse_active"] = renderer._active_process is not None
        l1_state["continuous_reuse_consumer"] = renderer._consumer_task is not None

    asyncio.run(run())
    l1_state["continuous_reuse_calls"] = stale_calls


@then("close makes no stale PGID calls and does not expose cleanup errors")
def continuously_reused_group_is_safe(l1_state: dict[str, Any]) -> None:
    assert l1_state["continuous_reuse_calls"] == []
    assert l1_state["continuous_reuse_error"] is ErrorCode.UNAVAILABLE
    assert l1_state["continuous_reuse_active"] is False
    assert l1_state["continuous_reuse_consumer"] is False


@given("an active renderer whose consumer owns process cleanup")
def active_renderer_consumer_owner(l1_state: dict[str, Any]) -> None:
    l1_state["close_owner_probe"] = True


@when("two close calls run concurrently")
def concurrent_close_owner(
    monkeypatch: pytest.MonkeyPatch,
    l1_state: dict[str, Any],
) -> None:
    assert l1_state["close_owner_probe"] is True
    stale_calls: list[tuple[int, int]] = []

    async def run() -> None:
        renderer = L1Renderer()
        loop = asyncio.get_running_loop()
        job = _Job(
            request=RendererRequest("parse_yaml", source="value: ok\n"),
            future=loop.create_future(),
            queue_deadline=loop.time() + 1,
            execution_deadline=loop.time() + 1,
        )
        renderer._active_job = job
        renderer._active_process = cast(Any, SimpleNamespace(pid=4242))
        started = asyncio.Event()
        release = asyncio.Event()

        async def consumer_owns_cleanup() -> None:
            started.set()
            await release.wait()
            renderer._active_process = None
            renderer._active_job = None

        def unexpected_stale_kill(pgid: int, sig: int) -> None:
            stale_calls.append((pgid, sig))
            raise AssertionError("close touched a reused PGID")

        renderer._consumer_task = asyncio.create_task(consumer_owns_cleanup())
        monkeypatch.setattr(group_module.os, "killpg", unexpected_stale_kill)
        first = asyncio.create_task(renderer.close())
        second = asyncio.create_task(renderer.close())
        await started.wait()
        release.set()
        await asyncio.gather(first, second)
        with pytest.raises(RendererError) as rejected:
            await job.future
        l1_state["close_owner_error"] = rejected.value.code
        l1_state["close_owner_active"] = renderer._active_process is not None

    asyncio.run(run())
    l1_state["close_owner_stale_calls"] = stale_calls


@then("close waits for the consumer without touching a reused PGID")
def close_owner_clean(l1_state: dict[str, Any]) -> None:
    assert l1_state["close_owner_error"] is ErrorCode.UNAVAILABLE
    assert l1_state["close_owner_active"] is False
    assert l1_state["close_owner_stale_calls"] == []


@given("Linux capability detection is slower than the renderer wall deadline")
def slow_context_detection(l1_state: dict[str, Any]) -> None:
    l1_state["context_entry_probe"] = {
        "detection_seconds": 0.08,
        "wall_time_seconds": 0.01,
    }


@when("entering the renderer async context")
def enter_renderer_context(
    monkeypatch: pytest.MonkeyPatch,
    l1_state: dict[str, Any],
) -> None:
    probe = l1_state["context_entry_probe"]
    cached = reaper_module.Pid1ReaperCapability(
        True,
        True,
        "test-init",
        "test-init",
        "/usr/bin/test-init",
        10,
        20,
        0o100755,
        0,
        30,
        40,
        readiness_nonce="0" * 32,
    )

    def slow_detector() -> reaper_module.Pid1ReaperCapability:
        time.sleep(probe["detection_seconds"])
        return cached

    spawn_calls = 0

    async def unexpected_spawn(*args: object, **kwargs: object) -> object:
        nonlocal spawn_calls
        del args, kwargs
        spawn_calls += 1
        raise AssertionError("context entry timeout must precede worker spawn")

    monkeypatch.setattr(supervisor.platform, "system", lambda: "Linux")
    monkeypatch.setattr(supervisor, "detect_pid1_reaper", slow_detector)
    monkeypatch.setattr(supervisor, "spawn_owned_worker", unexpected_spawn)

    async def run() -> None:
        renderer = L1Renderer(RendererLimits(wall_time_seconds=probe["wall_time_seconds"]))
        baseline_fds = _fd_count()
        heartbeat_ticks = 0
        stop = asyncio.Event()

        async def heartbeat() -> None:
            nonlocal heartbeat_ticks
            while not stop.is_set():
                heartbeat_ticks += 1
                await asyncio.sleep(0.002)

        beat = asyncio.create_task(heartbeat())
        try:
            with pytest.raises(RendererError) as error:
                await asyncio.wait_for(renderer.__aenter__(), timeout=0.5)
            observed = {
                "code": error.value.code,
                "heartbeat_ticks": heartbeat_ticks,
                "fd_delta": _fd_count() - baseline_fds,
            }
        finally:
            stop.set()
            await beat
            await renderer.close()
        l1_state["context_entry_observation"] = observed

    asyncio.run(run())
    l1_state["context_entry_spawn_calls"] = spawn_calls


@then("context entry times out responsively without spawning a worker")
def slow_context_detection_times_out(l1_state: dict[str, Any]) -> None:
    observed = l1_state["context_entry_observation"]
    assert observed["code"] is ErrorCode.TIMEOUT
    assert observed["heartbeat_ticks"] >= _MIN_HEARTBEATS
    assert observed["fd_delta"] == 0
    assert l1_state["context_entry_spawn_calls"] == 0


@given("a deliberately slow execution namespace scanner")
def slow_namespace_scanner_context(l1_state: dict[str, Any]) -> None:
    l1_state["slow_namespace_scanner"] = True


@when("cleanup waits for execution namespace membership")
def wait_for_slow_namespace_scan(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
    l1_state: dict[str, Any],
) -> None:
    assert l1_state["slow_namespace_scanner"] is True
    marker = tmp_path / "scanner.pid"
    script = (
        "import os,time; from pathlib import Path; "
        f"Path({str(marker)!r}).write_text(str(os.getpid())); time.sleep(30)"
    )
    monkeypatch.setattr(
        group_module,
        "NAMESPACE_SCAN_COMMAND",
        (sys.executable, "-I", "-c", script),
    )

    async def run() -> None:
        loop = asyncio.get_running_loop()
        ticks: list[float] = []
        stop = asyncio.Event()

        async def heartbeat() -> None:
            while not stop.is_set():
                ticks.append(loop.time())
                await asyncio.sleep(0.001)

        beat = asyncio.create_task(heartbeat())
        try:
            started = loop.time()
            result = await group_module._wait_execution_namespace_gone(123, 0.4)
            elapsed = loop.time() - started
        finally:
            stop.set()
            await beat
        gaps = [right - left for left, right in zip(ticks, ticks[1:], strict=False)]
        l1_state["namespace_scan_observation"] = {
            "result": result,
            "elapsed": elapsed,
            "ticks": len(ticks),
            "max_gap": max(gaps),
            "pid": int(marker.read_text()),
        }

    asyncio.run(run())
    l1_state["namespace_scan_pid_exists"] = _pid_exists(
        l1_state["namespace_scan_observation"]["pid"]
    )


@then("heartbeat timers and concurrent cleanup remain responsive")
def slow_namespace_scan_is_responsive(l1_state: dict[str, Any]) -> None:
    observation = l1_state["namespace_scan_observation"]
    assert observation["result"] is False
    assert observation["elapsed"] < _MAX_SCAN_WAIT_SECONDS
    assert observation["ticks"] >= _MIN_SCAN_HEARTBEATS
    assert observation["max_gap"] < _MAX_SCAN_GAP_SECONDS


@then("the scanner is deadline bounded and reaped")
def slow_namespace_scanner_is_reaped(l1_state: dict[str, Any]) -> None:
    assert l1_state["namespace_scan_pid_exists"] is False


@given("renderer cleanup paused before kill")
def paused_renderer_cleanup(l1_state: dict[str, Any]) -> None:
    l1_state["paused_cleanup"] = True


@when("the first close is cancelled and a second close retries")
def cancelled_close_retries_same_shutdown(l1_state: dict[str, Any]) -> None:
    assert l1_state["paused_cleanup"] is True

    async def run() -> None:
        renderer = L1Renderer()
        loop = asyncio.get_running_loop()
        job = _Job(
            request=RendererRequest("parse_yaml", source="value: ok\n"),
            future=loop.create_future(),
            queue_deadline=loop.time() + 1,
            execution_deadline=loop.time() + 1,
        )
        renderer._active_job = job
        renderer._active_process = cast(Any, object())
        started = asyncio.Event()
        release = asyncio.Event()
        finished = asyncio.Event()

        async def cleanup() -> None:
            started.set()
            await release.wait()
            renderer._active_process = None
            renderer._active_job = None
            finished.set()

        renderer._consumer_task = asyncio.create_task(cleanup())
        first = asyncio.create_task(renderer.close())
        await started.wait()
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
        consumer = renderer._consumer_task
        assert consumer is not None and not consumer.cancelled()
        shutdown = renderer._shutdown_task
        assert shutdown is not None and not shutdown.done()

        second = asyncio.create_task(renderer.close())
        assert renderer._shutdown_task is shutdown
        release.set()
        await asyncio.wait_for(second, timeout=1)
        await renderer.close()
        l1_state["shutdown_observation"] = {
            "finished": finished.is_set(),
            "consumer_cancelled": consumer.cancelled(),
            "active_job": renderer._active_job,
            "active_process": renderer._active_process,
            "consumer": renderer._consumer_task,
            "shutdown": renderer._shutdown_task,
        }
        with pytest.raises(RendererError) as rejected:
            await job.future
        l1_state["shutdown_error"] = rejected.value.code

    asyncio.run(run())


@then("the same shutdown owner completes kill and reap before references clear")
def cancelled_close_reuses_owner(l1_state: dict[str, Any]) -> None:
    assert l1_state["shutdown_error"] is ErrorCode.UNAVAILABLE
    assert l1_state["shutdown_observation"] == {
        "finished": True,
        "consumer_cancelled": False,
        "active_job": None,
        "active_process": None,
        "consumer": None,
        "shutdown": None,
    }


@given("corrupt workers emit unpaired surrogate result and chunk frames")
def corrupt_worker_surrogate_context(l1_state: dict[str, Any]) -> None:
    l1_state["corrupt_result"] = b'{"event":"result","value":"\\ud800"}\n'
    l1_state["corrupt_chunk"] = (
        b'{"event":"start"}\n{"event":"chunk","data":"\\ud800"}\n{"event":"end"}\n'
    )
    l1_state["valid_result"] = b'{"event":"result","value":"\\ud83d\\ude00"}\n'
    l1_state["valid_chunk"] = (
        b'{"event":"start"}\n{"event":"chunk","data":"\\ud83d\\ude00"}\n{"event":"end"}\n'
    )


def _worker_for_payload(payload: bytes) -> tuple[str, ...]:
    return (
        sys.executable,
        "-c",
        "import sys; sys.stdin.buffer.readline(); "
        f"sys.stdout.buffer.write({payload!r}); sys.stdout.buffer.flush()",
    )


@when("public parse and render operations decode those frames")
def decode_corrupt_worker_surrogates(l1_state: dict[str, Any]) -> None:
    source = "{{ value }}"
    compiled = CompiledTemplate(source=source, digest=template_digest(source), ast_nodes=2)

    async def run() -> None:
        async with L1Renderer(
            _worker_command=_worker_for_payload(l1_state["corrupt_result"])
        ) as renderer:
            with pytest.raises(RendererError) as result_error:
                await renderer.parse_yaml("value: corrupt\n")
        async with L1Renderer(
            _worker_command=_worker_for_payload(l1_state["corrupt_chunk"])
        ) as renderer:
            with pytest.raises(RendererError) as chunk_error:
                await renderer.render(compiled, {"value": "x"})
        async with L1Renderer(
            _worker_command=_worker_for_payload(l1_state["valid_result"])
        ) as renderer:
            valid_result = await renderer.parse_yaml("value: valid\n")
        async with L1Renderer(
            _worker_command=_worker_for_payload(l1_state["valid_chunk"])
        ) as renderer:
            valid_chunk = await renderer.render(compiled, {"value": "x"})
        l1_state["surrogate_observation"] = {
            "result_code": result_error.value.code,
            "chunk_code": chunk_error.value.code,
            "valid_result": valid_result,
            "valid_chunk": valid_chunk,
        }

    asyncio.run(run())


@then("both operations fail as worker crashed and valid Unicode remains accepted")
def corrupt_worker_surrogate_is_worker_crashed(l1_state: dict[str, Any]) -> None:
    assert l1_state["surrogate_observation"] == {
        "result_code": ErrorCode.WORKER_CRASHED,
        "chunk_code": ErrorCode.WORKER_CRASHED,
        "valid_result": "😀",
        "valid_chunk": "😀",
    }


class _Rf10kWriter:
    def __init__(self) -> None:
        self.writes: list[bytes] = []
        self.drains = 0

    def write(self, data: bytes, /) -> None:
        self.writes.append(data)

    async def drain(self) -> None:
        self.drains += 1

    def close(self) -> None:
        pass


@given("the repository requires a fixed system-preferred Python distribution")
def fixed_python_distribution_context(l1_state: dict[str, Any]) -> None:
    root = Path(__file__).resolve().parents[3]
    pyproject = (root / "pyproject.toml").read_text()
    workflow = (root / ".github/workflows/ci.yml").read_text()
    assert 'python-preference = "system"' in pyproject
    assert workflow.index(
        "actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065"
    ) < workflow.index("astral-sh/setup-uv@d4b2f3b6ecc6e67c4457f6d3e41ec42d3d0fcb86")
    l1_state["rf10k_writer"] = _Rf10kWriter()


@when("a legal dense JSON input near one mebibyte is serialized")
def serialize_dense_json(l1_state: dict[str, Any]) -> None:
    input_value = [0] * _DENSE_JSON_INTEGERS
    request = RendererRequest(
        "render",
        source="{{ input }}",
        input_value=input_value,
    )
    asyncio.run(write_request(l1_state["rf10k_writer"], request, RendererLimits()))
    l1_state["rf10k_decoded"] = io.BytesIO(b"".join(l1_state["rf10k_writer"].writes))


@then("Linux exposes the real pidfd and memfd APIs with bounded parts and drains")
def fixed_python_and_parts_are_bounded(l1_state: dict[str, Any]) -> None:
    writer = cast(_Rf10kWriter, l1_state["rf10k_writer"])
    headers = [item.split(b"\n", 1)[0] for item in writer.writes if item[:2] in {b"S ", b"I "}]
    sizes = [int(line.split(b" ", 1)[1]) for line in headers]
    request, limits = read_request(cast(io.BytesIO, l1_state["rf10k_decoded"]))

    if sys.platform.startswith("linux"):
        assert callable(getattr(os, "pidfd_open", None))
        assert callable(getattr(os, "memfd_create", None))
    assert len(headers) <= _MAX_DENSE_JSON_PARTS
    assert writer.drains <= _MAX_DENSE_JSON_PARTS
    assert max(sizes) <= MAX_CHUNK_BYTES
    assert request.input_value == [0] * _DENSE_JSON_INTEGERS
    assert limits == RendererLimits()


@given("a killed worker whose descendant keeps stdout open")
def killed_worker_with_stdout_descendant(monkeypatch: pytest.MonkeyPatch) -> None:
    release = asyncio.Event()

    async def completed_writer(*args: object, **kwargs: object) -> None:
        del args, kwargs

    async def blocked_stdout(*args: object, **kwargs: object) -> object:
        del args, kwargs
        await release.wait()
        return None

    async def ignored(*args: object, **kwargs: object) -> None:
        del args, kwargs

    async def killed_worker(*args: object, **kwargs: object) -> int:
        del args, kwargs
        return -signal.SIGKILL

    monkeypatch.setattr(ipc, "write_request", completed_writer)
    monkeypatch.setattr(ipc, "read_response", blocked_stdout)
    monkeypatch.setattr(ipc, "drain_stderr", ignored)
    monkeypatch.setattr(ipc, "read_worker_exit", killed_worker)


@when("renderer IPC waits for a first completion")
def renderer_ipc_waits_for_first_completion(l1_state: dict[str, Any]) -> None:
    process = cast(Any, SimpleNamespace(stdin=object(), stdout=object(), stderr=object()))

    async def run() -> None:
        with pytest.raises(ipc.WorkerExit) as error:
            await asyncio.wait_for(
                ipc.exchange_worker(
                    process,
                    RendererRequest("parse_yaml", source="value: ok\n"),
                    RendererLimits(),
                    status_fd=9,
                ),
                timeout=0.2,
            )
        l1_state["rf10k_worker_returncode"] = error.value.returncode

    asyncio.run(run())


@then("the exchange reports worker exit without waiting for stdout EOF")
def exchange_reports_worker_exit(l1_state: dict[str, Any]) -> None:
    assert l1_state["rf10k_worker_returncode"] == -signal.SIGKILL


@given("a trusted launcher identity for systemd PID1 starttime zero")
def trusted_launcher_starttime_zero(
    monkeypatch: pytest.MonkeyPatch,
    l1_state: dict[str, Any],
) -> None:
    nonce = "b" * 32
    executable = SimpleNamespace(
        name="systemd",
        path="/usr/lib/systemd/systemd",
        device=10,
        inode=20,
        mode=0o100755,
        uid=0,
    )
    l1_state["rf10k_launcher_payload"] = {
        "schema_version": 1,
        "ready": True,
        "pid1_comm": "systemd",
        "executable_path": executable.path,
        "device": executable.device,
        "inode": executable.inode,
        "mode": executable.mode,
        "uid": executable.uid,
        "pid_namespace_inode": 30,
        "pid1_starttime": 0,
        "readiness_nonce": nonce,
        "monitor_socket_name": identity_monitor.socket_name(nonce),
    }
    monkeypatch.setattr(launcher, "_executable_identity", lambda path: executable)
    monkeypatch.setattr(launcher, "pid_namespace_inode", lambda: 30)
    monkeypatch.setattr(launcher, "pid1_starttime", lambda: 0)


@when("the launcher reconstructs the cached capability")
def launcher_reconstructs_capability(l1_state: dict[str, Any]) -> None:
    l1_state["rf10k_launcher_capability"] = launcher._launcher_capability(
        l1_state["rf10k_launcher_payload"],
        9,
    )


@then("the full executable identity remains ready")
def launcher_pid1_zero_is_ready(l1_state: dict[str, Any]) -> None:
    capability = l1_state["rf10k_launcher_capability"]
    assert capability is not None
    assert capability.ready
    assert capability.pid1_starttime == 0
    assert capability.identity is not None
