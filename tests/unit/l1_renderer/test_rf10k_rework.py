from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import time
from array import array
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from integration.l1_renderer.ci_adapter import github_actions_without_real_reaper

from ars.plugin_runtime.l1.renderer import ipc as ipc_module
from ars.plugin_runtime.l1.renderer import launcher as launcher_module
from ars.plugin_runtime.l1.renderer import sentinel as sentinel_module
from ars.plugin_runtime.l1.renderer.errors import ErrorCode, RendererError
from ars.plugin_runtime.l1.renderer.identity_monitor import socket_name
from ars.plugin_runtime.l1.renderer.ipc import (
    ProtocolFailure,
    WorkerExit,
    _await_exchange,
    exchange_worker,
)
from ars.plugin_runtime.l1.renderer.limits import RendererLimits
from ars.plugin_runtime.l1.renderer.models import CompiledTemplate, template_digest
from ars.plugin_runtime.l1.renderer.request import (
    MAX_CHUNK_BYTES,
    MAX_HEADER_BYTES,
    RendererRequest,
    _write_parts,
    read_request,
    write_request,
)
from ars.plugin_runtime.l1.renderer.sentinel import KeeperStartupReport, read_keeper_report
from ars.plugin_runtime.l1.renderer.supervisor import L1Renderer

_ONE_MIB_INTEGER_ARRAY = [0] * 524_287
_EVENT_LOOP_GAP_LIMIT_SECONDS = 0.08
_MIN_HEARTBEAT_TICKS = 4
_MAX_EXPECTED_PARTS = 130
_FUNCTIONAL_PAYLOAD_ITEMS = 2_048
_FUNCTIONAL_PAYLOAD = list(range(_FUNCTIONAL_PAYLOAD_ITEMS))
_FUNCTIONAL_TEMPLATE = "{{ input | length }}"
_WORKER_CRASH_CLASSIFICATION_LIMIT_SECONDS = 0.8
_WORKER_EXEC_FAILURE_EXIT = 127


class _RecordingWriter:
    def __init__(self) -> None:
        self.writes: list[bytes] = []
        self.drains = 0
        self.closed = False

    def write(self, data: bytes, /) -> None:
        self.writes.append(data)

    async def drain(self) -> None:
        self.drains += 1

    def close(self) -> None:
        self.closed = True


@pytest.mark.asyncio
async def test_legal_one_mib_json_does_not_block_event_loop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = "{{ input }}"
    compiled = CompiledTemplate(
        source=source,
        digest=template_digest(source),
        ast_nodes=1,
    )
    renderer = L1Renderer()

    async def submit(request: RendererRequest) -> object:
        del request
        return "ok"

    monkeypatch.setattr(renderer, "_submit", submit)
    loop = asyncio.get_running_loop()
    ticks: list[float] = []
    stop = asyncio.Event()

    async def heartbeat() -> None:
        while not stop.is_set():
            ticks.append(loop.time())
            await asyncio.sleep(0.001)

    beat = asyncio.create_task(heartbeat())
    await asyncio.sleep(0.005)
    started = loop.time()
    assert await renderer.render(compiled, _ONE_MIB_INTEGER_ARRAY) == "ok"
    elapsed = loop.time() - started
    await asyncio.sleep(0.005)
    stop.set()
    await beat
    await renderer.close()

    assert elapsed < _EVENT_LOOP_GAP_LIMIT_SECONDS
    assert len(ticks) >= _MIN_HEARTBEAT_TICKS
    assert (
        max(right - left for left, right in zip(ticks, ticks[1:], strict=False))
        < _EVENT_LOOP_GAP_LIMIT_SECONDS
    )


@pytest.mark.asyncio
async def test_one_mib_dense_json_uses_bounded_parts_and_drains() -> None:
    writer = _RecordingWriter()
    request = RendererRequest(
        "render",
        source="{{ input }}",
        input_value=_ONE_MIB_INTEGER_ARRAY,
    )

    await write_request(writer, request, RendererLimits())

    part_headers = [item.split(b"\n", 1)[0] for item in writer.writes if item[:2] in {b"S ", b"I "}]
    parts = [line.split(b" ", 1) for line in part_headers]
    payload_sizes = [int(size) for _, size in parts]
    assert writer.closed
    assert len(part_headers) <= _MAX_EXPECTED_PARTS
    assert writer.drains <= _MAX_EXPECTED_PARTS
    assert max(payload_sizes) <= MAX_CHUNK_BYTES
    assert len(b"".join(writer.writes)) <= (
        RendererLimits().input_bytes
        + MAX_HEADER_BYTES
        + _MAX_EXPECTED_PARTS * (MAX_CHUNK_BYTES + 16)
        + len("{{ input }}")
        + 8
    )

    decoded, limits = read_request(io.BytesIO(b"".join(writer.writes)))
    assert decoded.operation == "render"
    assert decoded.source == "{{ input }}"
    assert decoded.input_value == _ONE_MIB_INTEGER_ARRAY
    assert limits == RendererLimits()


def _mutation_phase_excludes_performance_gate() -> bool:
    return os.environ.get("MUTANT_UNDER_TEST") not in (None, "", "fail")


@pytest.mark.asyncio
async def test_dense_request_round_trip_and_render_result_are_functionally_correct() -> None:
    writer = _RecordingWriter()
    request = RendererRequest(
        "render",
        source=_FUNCTIONAL_TEMPLATE,
        input_value=_FUNCTIONAL_PAYLOAD,
    )
    await write_request(writer, request, RendererLimits())

    part_headers = [item.split(b"\n", 1)[0] for item in writer.writes if item[:2] in {b"S ", b"I "}]
    payload_sizes = [int(line.split(b" ", 1)[1]) for line in part_headers]
    assert writer.closed
    assert part_headers
    assert len(part_headers) <= _MAX_EXPECTED_PARTS
    assert max(payload_sizes) <= MAX_CHUNK_BYTES

    decoded, limits = read_request(io.BytesIO(b"".join(writer.writes)))
    assert decoded.operation == "render"
    assert decoded.source == _FUNCTIONAL_TEMPLATE
    assert decoded.input_value == _FUNCTIONAL_PAYLOAD
    assert limits == RendererLimits()

    renderer = L1Renderer()
    async with renderer:
        compiled = await renderer.compile(_FUNCTIONAL_TEMPLATE)
        result = await renderer.render(compiled, _FUNCTIONAL_PAYLOAD)
    assert result == str(_FUNCTIONAL_PAYLOAD_ITEMS)


@pytest.mark.skipif(
    _mutation_phase_excludes_performance_gate(),
    reason="performance gate is excluded from mutmut stats and mutation phases",
)
def test_subprocess_dense_json_keeps_event_loop_and_render_bounded() -> None:
    root = Path(__file__).parents[3]
    probe = root / "tests/integration/l1_renderer/rf10k_limits_probe.py"
    environment = os.environ.copy()
    environment["PYTHONPATH"] = os.pathsep.join((str(root / "src"), str(root / "tests")))

    completed = subprocess.run(
        (sys.executable, str(probe)),
        cwd=root,
        env=environment,
        text=True,
        capture_output=True,
        timeout=20,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr
    measured = json.loads(completed.stdout)
    assert measured["result"] == "524287"
    assert measured["max_heartbeat_gap_ms"] < _EVENT_LOOP_GAP_LIMIT_SECONDS * 1000
    assert max(measured["parts_per_writer"]) <= _MAX_EXPECTED_PARTS
    assert measured["max_payload_bytes"] <= MAX_CHUNK_BYTES


@pytest.mark.asyncio
@pytest.mark.skipif(
    not sys.platform.startswith("linux") or github_actions_without_real_reaper(),
    reason="real Linux namespace cleanup is required",
)
async def test_worker_sigkill_with_stdout_descendant_is_worker_crashed(
    tmp_path: Path,
) -> None:
    worker_marker = tmp_path / "worker-host-pid"
    child_marker = tmp_path / "child-host-pid"
    worker = f"""
import os
import time
from pathlib import Path

def host_pid():
    status = Path('/proc/self/status').read_text(encoding='ascii')
    nspid = next(line for line in status.splitlines() if line.startswith('NSpid:'))
    return int(nspid.split()[1])

child = os.fork()
if child == 0:
    Path({str(child_marker)!r}).write_text(str(host_pid()), encoding='ascii')
    time.sleep(60)
    os._exit(0)
Path({str(worker_marker)!r}).write_text(str(host_pid()), encoding='ascii')
os.read(0, 1)
while True:
    time.sleep(1)
"""
    renderer = L1Renderer(_worker_command=(sys.executable, "-c", worker))
    request = asyncio.create_task(renderer.parse_yaml("value: crash\n"))
    deadline = time.monotonic() + 2
    while (not worker_marker.exists() or not child_marker.exists()) and time.monotonic() < deadline:
        await asyncio.sleep(0.01)
    assert worker_marker.exists()
    assert child_marker.exists()
    worker_pid = int(worker_marker.read_text())
    child_pid = int(child_marker.read_text())
    started = time.monotonic()
    try:
        os.kill(worker_pid, signal.SIGKILL)
        with pytest.raises(RendererError) as error:
            await asyncio.wait_for(request, timeout=1)
        elapsed = time.monotonic() - started
    finally:
        for pid in (child_pid, worker_pid):
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)
        await renderer.close()

    assert error.value.code is ErrorCode.WORKER_CRASHED
    assert elapsed < _WORKER_CRASH_CLASSIFICATION_LIMIT_SECONDS
    assert not Path(f"/proc/{worker_pid}").exists()
    assert not Path(f"/proc/{child_pid}").exists()


@pytest.mark.asyncio
async def test_worker_exit_preempts_stdout_held_open_by_descendant(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    release = asyncio.Event()
    stdout_started = asyncio.Event()

    async def completed_writer(*args: object, **kwargs: object) -> None:
        del args, kwargs

    async def blocked_stdout(*args: object, **kwargs: object) -> object:
        del args, kwargs
        stdout_started.set()
        await release.wait()
        return None

    async def ignore_stderr(*args: object, **kwargs: object) -> None:
        del args, kwargs

    async def exited_worker(*args: object, **kwargs: object) -> int:
        del args, kwargs
        return -signal.SIGKILL

    monkeypatch.setattr(ipc_module, "write_request", completed_writer)
    monkeypatch.setattr(ipc_module, "read_response", blocked_stdout)
    monkeypatch.setattr(ipc_module, "drain_stderr", ignore_stderr)
    monkeypatch.setattr(ipc_module, "read_worker_exit", exited_worker)
    process = cast(Any, SimpleNamespace(stdin=object(), stdout=object(), stderr=object()))

    with pytest.raises(WorkerExit) as error:
        await asyncio.wait_for(
            exchange_worker(
                process,
                RendererRequest("parse_yaml", source="value: ok\n"),
                RendererLimits(),
                status_fd=9,
            ),
            timeout=0.2,
        )

    release.set()
    await stdout_started.wait()
    assert error.value.returncode == -signal.SIGKILL


@pytest.mark.asyncio
async def test_worker_exit_after_stdout_still_preserves_nonzero_status() -> None:
    async def writer() -> None:
        return None

    async def stdout() -> str:
        return "ok"

    async def worker_exit() -> int:
        await asyncio.sleep(0.005)
        return -signal.SIGKILL

    async def stderr() -> None:
        return None

    writer_task = asyncio.create_task(writer())
    stdout_task = asyncio.create_task(stdout())
    exit_task = asyncio.create_task(worker_exit())
    stderr_task = asyncio.create_task(stderr())
    with pytest.raises(WorkerExit) as error:
        await _await_exchange(writer_task, stdout_task, exit_task, stderr_task)

    assert error.value.returncode == -signal.SIGKILL


@pytest.mark.asyncio
async def test_resource_error_frame_precedes_simultaneous_worker_exit() -> None:
    async def writer() -> None:
        return None

    async def stdout() -> object:
        raise RendererError(ErrorCode.RESOURCE_EXHAUSTED)

    async def worker_exit() -> int:
        return 124

    async def stderr() -> None:
        return None

    with pytest.raises(RendererError) as error:
        await _await_exchange(
            asyncio.create_task(writer()),
            asyncio.create_task(stdout()),
            asyncio.create_task(worker_exit()),
            asyncio.create_task(stderr()),
        )

    assert error.value.code is ErrorCode.RESOURCE_EXHAUSTED


@pytest.mark.asyncio
async def test_protocol_failure_with_nonzero_exit_is_worker_exit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def completed_writer(*args: object, **kwargs: object) -> None:
        del args, kwargs

    async def protocol_failure(*args: object, **kwargs: object) -> object:
        del args, kwargs
        raise ProtocolFailure

    async def ignore_stderr(*args: object, **kwargs: object) -> None:
        del args, kwargs

    async def worker_exit(*args: object, **kwargs: object) -> int:
        del args, kwargs
        await asyncio.sleep(0.005)
        return _WORKER_EXEC_FAILURE_EXIT

    monkeypatch.setattr(ipc_module, "write_request", completed_writer)
    monkeypatch.setattr(ipc_module, "read_response", protocol_failure)
    monkeypatch.setattr(ipc_module, "drain_stderr", ignore_stderr)
    monkeypatch.setattr(ipc_module, "read_worker_exit", worker_exit)
    process = cast(Any, SimpleNamespace(stdin=object(), stdout=object(), stderr=object()))

    with pytest.raises(WorkerExit) as error:
        await exchange_worker(
            process,
            RendererRequest("parse_yaml", source="value: ok\n"),
            RendererLimits(),
            status_fd=9,
        )
    assert error.value.returncode == _WORKER_EXEC_FAILURE_EXIT


@pytest.mark.asyncio
async def test_input_writer_rejects_an_empty_chunk_source() -> None:
    with pytest.raises(RendererError) as error:
        await _write_parts(_RecordingWriter(), b"I", iter(()))
    assert error.value.code is ErrorCode.INVALID_CONFIG


@pytest.mark.asyncio
async def test_linux_keeper_report_accepts_one_valid_descriptor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sentinel_module.sys, "platform", "linux")
    monkeypatch.setattr(sentinel_module, "_pidfd_target_pid", lambda descriptor: 432)
    reader, writer = socket.socketpair()
    descriptor, descriptor_write = os.pipe()
    writer.sendmsg(
        [struct.pack("!i", 432)],
        [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [descriptor]))],
    )
    try:
        report = await read_keeper_report(
            reader,
            asyncio.get_running_loop().time() + 1,
        )
        assert report == KeeperStartupReport(432, report.pidfd)
        assert report.pidfd is not None
        os.close(report.pidfd)
    finally:
        reader.close()
        writer.close()
        os.close(descriptor)
        os.close(descriptor_write)


def test_launcher_accepts_pid1_starttime_zero(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    nonce = "a" * 32
    executable = SimpleNamespace(
        name="systemd",
        path="/usr/lib/systemd/systemd",
        device=10,
        inode=20,
        mode=0o100755,
        uid=0,
    )
    payload = {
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
        "monitor_socket_name": socket_name(nonce),
    }
    monkeypatch.setattr(launcher_module, "_executable_identity", lambda path: executable)
    monkeypatch.setattr(launcher_module, "pid_namespace_inode", lambda: 30)
    monkeypatch.setattr(launcher_module, "pid1_starttime", lambda: 0)

    capability = launcher_module._launcher_capability(payload, 9)

    assert capability is not None
    assert capability.ready
    assert capability.pid1_starttime == 0
    assert capability.identity is not None


def test_negative_received_pidfd_is_rejected_explicitly() -> None:
    with pytest.raises(OSError, match="invalid keeper pidfd"):
        sentinel_module._validate_received_pidfd(-1, 432)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux fixed interpreter gate")
def test_linux_python_distribution_exposes_pidfd_and_memfd() -> None:
    pidfd_open = getattr(os, "pidfd_open", None)
    memfd_create = getattr(os, "memfd_create", None)
    assert callable(pidfd_open)
    assert callable(memfd_create)
    pidfd = int(pidfd_open(os.getpid()))
    memfd = int(memfd_create("ars-rf10k-capability"))
    os.close(pidfd)
    os.close(memfd)


def test_repository_pins_the_fixed_python_distribution_path() -> None:
    root = Path(__file__).parents[3]
    pyproject = (root / "pyproject.toml").read_text()
    workflow = (root / ".github/workflows/ci.yml").read_text()
    nightly = (root / ".github/workflows/quality-nightly.yml").read_text()

    assert 'python-preference = "system"' in pyproject
    assert "runs-on: ubuntu-24.04" in workflow
    assert "actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065" in workflow
    setup_python = workflow.index("actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065")
    setup_uv = workflow.index("astral-sh/setup-uv@d4b2f3b6ecc6e67c4457f6d3e41ec42d3d0fcb86")
    assert setup_python < setup_uv
    uv_step = workflow[setup_uv : workflow.index("- run: uv sync --locked", setup_uv)]
    assert "python-version:" not in uv_step
    assert 'assert callable(getattr(os, "pidfd_open", None))' in workflow
    assert 'assert callable(getattr(os, "memfd_create", None))' in workflow
    assert nightly.index(
        "actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065"
    ) < nightly.index("astral-sh/setup-uv@d4b2f3b6ecc6e67c4457f6d3e41ec42d3d0fcb86")
    assert (
        "python-version:"
        not in nightly[
            nightly.index(
                "astral-sh/setup-uv@d4b2f3b6ecc6e67c4457f6d3e41ec42d3d0fcb86"
            ) : nightly.index("Verify fixed Linux Python fd APIs")
        ]
    )
