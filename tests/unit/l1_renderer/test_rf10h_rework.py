from __future__ import annotations

import asyncio
import contextlib
import json
import os
import signal
import socket
import subprocess
import sys
import time
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from integration.l1_renderer.ci_adapter import github_actions_without_real_reaper

from ars.plugin_runtime.l1.renderer import (
    ErrorCode,
    L1Renderer,
    RendererError,
    RendererLimits,
    execution_namespace,
    supervisor,
)
from ars.plugin_runtime.l1.renderer import execution as execution_module
from ars.plugin_runtime.l1.renderer import process as process_module
from ars.plugin_runtime.l1.renderer.namespace_scan import NamespaceScanner
from ars.plugin_runtime.l1.renderer.process_group import (
    ProcessGroupCleanupError,
    ProcessGroupSentinel,
)
from ars.plugin_runtime.l1.renderer.reaper import Pid1ReaperCapability
from ars.plugin_runtime.l1.renderer.sentinel import KeeperStartupReport

_ENTRY_BOUND_SECONDS = 0.2
_MIN_HEARTBEATS = 2
_NAMESPACE_INODE = 42
_RETRY_CALL_COUNT = 2
_TREE_PROCESS_COUNT = 4


def _fd_count() -> int:
    path = "/proc/self/fd" if os.path.exists("/proc/self/fd") else "/dev/fd"
    return len(os.listdir(path))


def test_execution_namespace_status_parsing_rejects_invalid_data(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    missing = tmp_path / "missing"
    assert execution_namespace._read_namespace_pids(str(missing)) == []

    no_nspid = tmp_path / "no-nspid"
    no_nspid.write_text("Name:\tpython\n", encoding="ascii")
    assert execution_namespace._read_namespace_pids(str(no_nspid)) == []

    invalid = tmp_path / "invalid"
    invalid.write_text("NSpid:\t12\tnot-a-pid\n", encoding="ascii")
    assert execution_namespace._read_namespace_pids(str(invalid)) == []

    undecodable = tmp_path / "undecodable"
    undecodable.write_bytes(b"\xff\xfe")
    assert execution_namespace._read_namespace_pids(str(undecodable)) == []

    valid = tmp_path / "valid"
    valid.write_text("Name:\tpython\nNSpid:\t42\t2\n", encoding="ascii")
    assert execution_namespace._read_namespace_pids(str(valid)) == [42, 2]
    monkeypatch.setattr(
        execution_namespace,
        "_read_namespace_pids",
        lambda path: [12, 2],
    )
    assert execution_namespace._namespace_pids(12) == [12, 2]
    assert execution_namespace._self_namespace_pids() == [12, 2]


def test_execution_namespace_inode_reads_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Inode:
        st_ino = _NAMESPACE_INODE

    monkeypatch.setattr(execution_namespace.os, "stat", lambda path: Inode())
    assert execution_namespace.execution_namespace_inode(12) == _NAMESPACE_INODE
    monkeypatch.setattr(
        execution_namespace.os,
        "stat",
        lambda path: (_ for _ in ()).throw(OSError(path)),
    )
    with pytest.raises(OSError, match="namespace disappeared"):
        execution_namespace.execution_namespace_inode(12)


def test_execution_namespace_init_requires_namespace_pid_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(execution_namespace.sys, "platform", "darwin")
    execution_namespace.verify_execution_namespace_init(-1)

    monkeypatch.setattr(execution_namespace.sys, "platform", "linux")
    with pytest.raises(OSError, match="namespace init"):
        execution_namespace.verify_execution_namespace_init(0)
    monkeypatch.setattr(execution_namespace, "_namespace_pids", lambda pid: [pid, 2])
    with pytest.raises(OSError, match="namespace init"):
        execution_namespace.verify_execution_namespace_init(12)
    monkeypatch.setattr(execution_namespace, "_namespace_pids", lambda pid: [pid, 1])
    execution_namespace.verify_execution_namespace_init(12)


def test_execution_namespace_ready_validates_both_identities(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(execution_namespace.sys, "platform", "darwin")
    assert execution_namespace.execution_namespace_ready() is False

    monkeypatch.setattr(execution_namespace.sys, "platform", "linux")
    monkeypatch.delenv(execution_namespace.EXECUTION_NAMESPACE_FD_ENV, raising=False)
    assert execution_namespace.execution_namespace_ready() is False
    monkeypatch.setenv(execution_namespace.EXECUTION_NAMESPACE_FD_ENV, "invalid")
    assert execution_namespace.execution_namespace_ready() is False

    monkeypatch.setenv(execution_namespace.EXECUTION_NAMESPACE_FD_ENV, "9")
    monkeypatch.setattr(
        execution_namespace.os,
        "fstat",
        lambda fd: (_ for _ in ()).throw(OSError(fd)),
    )
    assert execution_namespace.execution_namespace_ready() is False

    class Inode:
        def __init__(self, value: int) -> None:
            self.st_ino = value

    monkeypatch.setattr(execution_namespace.os, "fstat", lambda fd: Inode(30))
    monkeypatch.setattr(execution_namespace.os, "stat", lambda path: Inode(30))
    monkeypatch.setattr(execution_namespace, "_namespace_pids", lambda pid: [pid, 1])
    monkeypatch.setattr(execution_namespace, "_self_namespace_pids", lambda: [12, 2])
    assert execution_namespace.execution_namespace_ready() is True
    monkeypatch.setattr(execution_namespace.os, "stat", lambda path: Inode(31))
    assert execution_namespace.execution_namespace_ready() is False
    monkeypatch.setattr(execution_namespace.os, "stat", lambda path: Inode(30))
    monkeypatch.setattr(execution_namespace, "_self_namespace_pids", lambda: [12, 1])
    assert execution_namespace.execution_namespace_ready() is False
    monkeypatch.setattr(execution_namespace, "_self_namespace_pids", lambda: [12, 2])
    monkeypatch.setattr(execution_namespace, "_namespace_pids", lambda pid: [pid, 2])
    assert execution_namespace.execution_namespace_ready() is False


def _children(pid: int) -> list[int]:
    path = Path(f"/proc/{pid}/task/{pid}/children")
    try:
        return [int(value) for value in path.read_text(encoding="ascii").split()]
    except (OSError, ValueError):
        return []


def _self_children() -> list[int]:
    return _children(os.getpid())


def _descendants(pid: int) -> list[int]:
    found: list[int] = []
    pending = [pid]
    while pending:
        current = pending.pop()
        nested = _children(current)
        found.extend(nested)
        pending.extend(nested)
    return found


async def _wait_tree(outer_pid: int, marker: Path) -> list[int]:
    for _ in range(300):
        values = _descendants(outer_pid)
        if marker.exists() and len(values) >= _TREE_PROCESS_COUNT:
            return values
        await asyncio.sleep(0.01)
    raise AssertionError("execution descendant tree did not start")


async def _wait_json_report(path: Path) -> dict[str, Any]:
    last_error: Exception | None = None
    for _ in range(300):
        try:
            report = json.loads(path.read_text(encoding="ascii"))
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            last_error = error
        else:
            if isinstance(report, dict):
                return report
            last_error = ValueError("JSON report must be an object")
        await asyncio.sleep(0.01)
    detail = f"{type(last_error).__name__}: {last_error}" if last_error is not None else "no read"
    raise AssertionError(f"worker JSON report was not complete: {path.name}: {detail}")


@pytest.mark.asyncio
async def test_wait_json_report_retries_a_partial_write(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "partial-report.json"
    payloads = iter(("", '{"value":', '{"value": 7}'))
    original_read_text = Path.read_text

    def staged_read_text(
        selected: Path,
        encoding: str | None = None,
        errors: str | None = None,
    ) -> str:
        if selected == path:
            return next(payloads)
        return original_read_text(selected, encoding=encoding, errors=errors)

    monkeypatch.setattr(Path, "read_text", staged_read_text)
    assert await _wait_json_report(path) == {"value": 7}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("payload", "error_name"),
    [
        ("", "JSONDecodeError"),
        ("[]", "ValueError"),
    ],
)
async def test_wait_json_report_preserves_the_last_validation_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    payload: str,
    error_name: str,
) -> None:
    path = tmp_path / "invalid-report.json"
    path.write_text(payload, encoding="ascii")

    async def immediate_sleep(seconds: float) -> None:
        del seconds

    monkeypatch.setattr(asyncio, "sleep", immediate_sleep)
    with pytest.raises(AssertionError, match=error_name):
        await _wait_json_report(path)


async def _wait_outer_pid(renderer: L1Renderer) -> int:
    for _ in range(200):
        active = renderer._active_process
        if active is not None:
            return active.pid
        await asyncio.sleep(0.01)
    raise AssertionError("outer sentinel did not start")


async def _public_error_name(call: asyncio.Task[object]) -> str:
    try:
        await asyncio.wait_for(call, timeout=3)
    except RendererError:
        return "RendererError"
    except BaseException as error:
        return type(error).__name__
    return ""


async def _close_test_renderer(
    renderer: L1Renderer,
    call: asyncio.Task[object],
    pids: set[int],
) -> None:
    if not call.done():
        call.cancel()
    await asyncio.gather(call, return_exceptions=True)
    with contextlib.suppress(Exception):
        await asyncio.wait_for(renderer.close(), timeout=2)
    for pid in pids:
        if pid > 0:
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)


def _group_exists(
    pgid: int,
    killpg: Callable[[int, int], None] = os.killpg,
) -> bool:
    try:
        killpg(pgid, 0)
    except ProcessLookupError:
        return False
    return True


def _namespace_pids(pid: int) -> list[int]:
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("NSpid:"):
                return [int(value) for value in line.split()[1:]]
    except (OSError, ValueError):
        pass
    return []


def _pid_exists(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return Path(f"/proc/{pid}").exists()


def _tree_command(marker: Path) -> tuple[str, ...]:
    code = f"""
import os
import sys
import time
from pathlib import Path

sys.stdin.buffer.readline()
worker_pid = os.getpid()
child_pid = os.fork()
if child_pid == 0:
    grandchild_pid = os.fork()
    if grandchild_pid == 0:
        time.sleep(30)
        os._exit(0)
    Path({str(marker)!r}).write_text("ready", encoding="ascii")
    time.sleep(30)
    os._exit(0)
time.sleep(30)
"""
    return (sys.executable, "-c", code)


@pytest.mark.asyncio
@pytest.mark.skipif(
    not hasattr(os, "uname")
    or os.uname().sysname != "Linux"
    or github_actions_without_real_reaper(),
    reason="real Linux PID namespace ownership requires docker-init",
)
async def test_double_anchor_loss_is_reclaimed_by_pid_namespace_ownership(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    marker = tmp_path / "double-anchor-tree-ready"
    baseline_fds = _fd_count()
    renderer = L1Renderer(
        RendererLimits(wall_time_seconds=0.4),
        _worker_command=_tree_command(marker),
    )
    call = asyncio.create_task(renderer.parse_yaml("value: tree\n"))
    pgid_calls: list[tuple[int, int]] = []
    original_killpg = process_module.os.killpg
    outer_pid = 0
    keeper_pid = 0
    descendant_pids: list[int] = []
    try:
        outer_pid = await _wait_outer_pid(renderer)
        descendant_pids = await _wait_tree(outer_pid, marker)
        keeper_pid = _children(outer_pid)[0]
        keeper_namespace_pid = _namespace_pids(keeper_pid)[-1]

        def recording_killpg(pgid: int, signum: int) -> None:
            pgid_calls.append((pgid, signum))
            original_killpg(pgid, signum)

        monkeypatch.setattr(process_module.os, "killpg", recording_killpg)
        os.kill(outer_pid, signal.SIGKILL)
        os.kill(keeper_pid, signal.SIGKILL)
        error_name = await _public_error_name(call)
        await renderer.close()
        remaining = [pid for pid in descendant_pids if _pid_exists(pid)]
        group_live = _group_exists(outer_pid, original_killpg)
        fd_count = _fd_count()
    finally:
        await _close_test_renderer(
            renderer,
            call,
            {outer_pid, keeper_pid, *descendant_pids},
        )

    assert remaining == []
    assert group_live is False
    assert error_name == "RendererError"
    assert pgid_calls == []
    assert keeper_namespace_pid == 1
    assert fd_count == baseline_fds


@pytest.mark.asyncio
@pytest.mark.skipif(
    not hasattr(os, "uname")
    or os.uname().sysname != "Linux"
    or github_actions_without_real_reaper(),
    reason="real Linux execution namespaces require docker-init",
)
async def test_worker_namespaces_preserve_the_parent_proc_pid1_view(tmp_path: Path) -> None:
    report_path = tmp_path / "namespace-report.json"
    worker_code = f"""
import json
import os
import time
from pathlib import Path

from ars.plugin_runtime.l1.renderer.execution_namespace import execution_namespace_ready

namespace_fd = int(os.environ["ARS_L1_RENDERER_EXECUTION_NAMESPACE_FD"])
Path({str(report_path)!r}).write_text(json.dumps({{
    "mount_namespace": os.readlink("/proc/self/ns/mnt"),
    "pid_namespace": os.readlink("/proc/self/ns/pid"),
    "proc_1_comm": Path("/proc/1/comm").read_text().strip(),
    "namespace_fd_inode": os.fstat(namespace_fd).st_ino,
    "namespace_self_inode": os.stat("/proc/self/ns/pid").st_ino,
    "self_pid": os.getpid(),
    "self_nspid": Path("/proc/self/status").read_text().split("NSpid:")[1].splitlines()[0].split(),
    "proc_1_nspid": Path("/proc/1/status").read_text().split("NSpid:")[1].splitlines()[0].split(),
    "execution_namespace_ready": execution_namespace_ready(),
}}), encoding="ascii")
time.sleep(30)
"""
    parent_mount_namespace = os.readlink("/proc/self/ns/mnt")
    parent_pid_namespace = os.readlink("/proc/self/ns/pid")
    parent_proc_1_comm = Path("/proc/1/comm").read_text().strip()
    baseline_fds = _fd_count()
    renderer = L1Renderer(
        RendererLimits(wall_time_seconds=0.2),
        _worker_command=(sys.executable, "-c", worker_code),
    )
    call = asyncio.create_task(renderer.parse_yaml("value: namespaces\n"))
    outer_pid = 0
    try:
        for _ in range(200):
            active = renderer._active_process
            if active is not None:
                outer_pid = active.pid
                break
            await asyncio.sleep(0.01)
        else:
            raise AssertionError("outer sentinel did not start")
        report = await _wait_json_report(report_path)
        keeper_pid = _children(outer_pid)[0]
        worker_pid = _children(keeper_pid)[0]
        keeper_comm = Path(f"/proc/{keeper_pid}/comm").read_text().strip()
        assert worker_pid > 0
        with pytest.raises(RendererError) as error:
            await asyncio.wait_for(call, timeout=1)
    finally:
        if not call.done():
            call.cancel()
        await asyncio.gather(call, return_exceptions=True)
        await renderer.close()

    assert error.value.code is ErrorCode.TIMEOUT
    assert report["mount_namespace"] != parent_mount_namespace
    assert report["pid_namespace"] != parent_pid_namespace
    assert report["proc_1_comm"] == parent_proc_1_comm
    assert report["proc_1_comm"] != keeper_comm
    assert report["namespace_fd_inode"] == report["namespace_self_inode"]
    assert report["self_pid"] != 1
    assert int(report["self_nspid"][-1]) != 1
    assert int(report["proc_1_nspid"][-1]) == 1
    assert report["execution_namespace_ready"] is True
    assert _fd_count() == baseline_fds


@pytest.mark.asyncio
@pytest.mark.skipif(
    not hasattr(os, "uname") or os.uname().sysname != "Linux",
    reason="execution namespaces require Linux",
)
async def test_unavailable_execution_namespaces_fail_closed_before_worker_exec(
    tmp_path: Path,
) -> None:
    if os.environ.get("ARS_EXPECT_EXECUTION_NAMESPACE_UNAVAILABLE") != "1":
        raise unittest.SkipTest("requires a Linux profile that denies unshare")
    probe = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            (
                "import os\n"
                "try:\n"
                "    os.unshare(0x10000000)\n"
                "except OSError as error:\n"
                "    raise SystemExit(0 if error.errno in (1, 13) else 2)\n"
                "raise SystemExit(3)\n"
            ),
        ],
        check=False,
        capture_output=True,
    )
    assert probe.returncode == 0, probe.stderr
    marker = tmp_path / "namespace-failure-worker-ran"
    baseline_children = _self_children()
    baseline_fds = _fd_count()
    renderer = L1Renderer(
        _worker_command=(
            sys.executable,
            "-c",
            "from pathlib import Path\n" + f"Path({str(marker)!r}).write_text('ran')",
        )
    )

    with pytest.raises(RendererError) as error:
        await renderer.parse_yaml("value: unavailable\n")
    await renderer.close()

    assert error.value.code is ErrorCode.UNAVAILABLE
    assert not marker.exists()
    assert _self_children() == baseline_children
    assert renderer._active_process is None
    assert renderer._consumer_task is None
    assert _fd_count() == baseline_fds


@pytest.mark.asyncio
@pytest.mark.skipif(
    not hasattr(os, "uname")
    or os.uname().sysname != "Linux"
    or github_actions_without_real_reaper(),
    reason="real Linux execution namespace gate requires docker-init",
)
async def test_worker_rejects_ready_host_pid1_without_namespace_fd() -> None:
    worker_code = f"""
import os
from dataclasses import replace

from ars.plugin_runtime.l1.renderer import sandbox, worker

capability = replace(sandbox.detect_pid1_reaper(), ready=True)
sandbox.detect_pid1_reaper = lambda: capability
os.environ.pop({execution_namespace.EXECUTION_NAMESPACE_FD_ENV!r}, None)
raise SystemExit(worker.main())
"""
    baseline_fds = _fd_count()
    renderer = L1Renderer(
        _worker_command=(sys.executable, "-I", "-c", worker_code),
    )
    with pytest.raises(RendererError) as error:
        await renderer.parse_yaml("value: namespace-required\n")
    await renderer.close()

    assert error.value.code is ErrorCode.UNAVAILABLE
    assert renderer._active_process is None
    assert renderer._consumer_task is None
    assert _fd_count() == baseline_fds


def _capability() -> Pid1ReaperCapability:
    return Pid1ReaperCapability(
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


@pytest.mark.asyncio
async def test_context_entry_capability_detection_has_a_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cached = _capability()
    detector_calls = 0

    def slow_detector() -> Pid1ReaperCapability:
        nonlocal detector_calls
        detector_calls += 1
        time.sleep(0.08)
        return cached

    monkeypatch.setattr(supervisor.platform, "system", lambda: "Linux")
    monkeypatch.setattr(supervisor, "detect_pid1_reaper", slow_detector)
    renderer = L1Renderer(RendererLimits(wall_time_seconds=0.01))
    baseline_fds = _fd_count()
    heartbeat_ticks = 0
    stop = asyncio.Event()

    async def heartbeat() -> None:
        nonlocal heartbeat_ticks
        while not stop.is_set():
            heartbeat_ticks += 1
            await asyncio.sleep(0.002)

    beat = asyncio.create_task(heartbeat())
    loop = asyncio.get_running_loop()
    started = loop.time()
    entered = False
    try:
        with pytest.raises(RendererError) as error:
            await asyncio.wait_for(renderer.__aenter__(), timeout=0.5)
            entered = True
        elapsed = loop.time() - started
    finally:
        stop.set()
        await beat
        await renderer.close()

    assert entered is False
    assert error.value.code is ErrorCode.TIMEOUT
    assert elapsed < _ENTRY_BOUND_SECONDS
    assert heartbeat_ticks >= _MIN_HEARTBEATS
    assert detector_calls >= 1
    assert _fd_count() == baseline_fds


@pytest.mark.asyncio
async def test_context_entry_rechecks_deadline_after_verification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    renderer = L1Renderer(RendererLimits(wall_time_seconds=0.001))

    async def slow_verification(deadline: float | None = None) -> None:
        del deadline
        await asyncio.sleep(0.002)

    monkeypatch.setattr(renderer, "_verify_available", slow_verification)
    with pytest.raises(RendererError) as error:
        await renderer.__aenter__()
    await renderer.close()
    assert error.value.code is ErrorCode.TIMEOUT


@pytest.mark.asyncio
async def test_context_entry_detector_failure_is_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(supervisor.platform, "system", lambda: "Linux")
    monkeypatch.setattr(
        supervisor,
        "detect_pid1_reaper",
        lambda: (_ for _ in ()).throw(RuntimeError("detector failed")),
    )
    renderer = L1Renderer()
    with pytest.raises(RendererError) as error:
        await renderer.__aenter__()
    await renderer.close()
    assert error.value.code is ErrorCode.UNAVAILABLE


async def _run_failed_startup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    program: str,
    *,
    namespace_init: bool = False,
) -> None:
    marker = tmp_path / "failed-startup-worker-ran"
    baseline_fds = _fd_count()
    monkeypatch.setattr(process_module, "SENTINEL_PROGRAM", program)
    if not namespace_init:
        monkeypatch.setattr(
            process_module,
            "verify_execution_namespace_init",
            lambda pid: None,
            raising=False,
        )
        monkeypatch.setattr(
            process_module,
            "execution_namespace_inode",
            lambda pid: _NAMESPACE_INODE,
            raising=False,
        )
    renderer = L1Renderer(
        _worker_command=(
            sys.executable,
            "-c",
            "from pathlib import Path\n" + f"Path({str(marker)!r}).write_text('ran')",
        )
    )

    with pytest.raises(RendererError) as error:
        await renderer.parse_yaml("value: startup\n")
    await renderer.close()

    assert error.value.code is ErrorCode.UNAVAILABLE
    assert not marker.exists()
    assert renderer._active_process is None
    assert renderer._consumer_task is None
    assert _fd_count() == baseline_fds


@pytest.mark.asyncio
async def test_spawn_cleanup_failure_preserves_owner_for_retry_close(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    baseline_fds = _fd_count()
    baseline_tasks = set(asyncio.all_tasks())

    async def missing_worker_marker(fd: int, deadline: float) -> None:
        del fd, deadline
        raise OSError("worker marker missing")

    async def fail_spawn_reap(*args: object, **kwargs: object) -> None:
        del args, kwargs
        raise ProcessGroupCleanupError("spawn reap pending")

    real_execution_reap = execution_module.reap_process
    supervisor_reap_calls = 0

    async def fail_first_supervisor_reap(
        process: asyncio.subprocess.Process,
        owner: ProcessGroupSentinel,
        timeout_seconds: float = 1.0,
        *,
        namespace_scanner: NamespaceScanner | None = None,
    ) -> None:
        nonlocal supervisor_reap_calls
        supervisor_reap_calls += 1
        if supervisor_reap_calls == 1:
            raise ProcessGroupCleanupError("supervisor reap pending")
        await real_execution_reap(
            process,
            owner,
            timeout_seconds,
            namespace_scanner=namespace_scanner,
        )

    monkeypatch.setattr(process_module, "read_worker_started", missing_worker_marker)
    monkeypatch.setattr(process_module, "reap_process", fail_spawn_reap)
    monkeypatch.setattr(execution_module, "reap_process", fail_first_supervisor_reap)
    renderer = L1Renderer()

    with pytest.raises(RendererError) as error:
        await renderer.parse_yaml("value: spawn-cleanup\n")
    for _ in range(100):
        consumer = renderer._consumer_task
        if consumer is not None and consumer.done():
            break
        await asyncio.sleep(0.01)
    else:
        raise AssertionError("consumer did not stop after cleanup failure")
    with pytest.raises(ProcessGroupCleanupError, match="supervisor reap pending"):
        await consumer

    cleanup_state = renderer._cleanup_state
    assert error.value.code is ErrorCode.UNAVAILABLE
    assert renderer._closed
    assert cleanup_state is not None
    assert cleanup_state.process is not None
    assert cleanup_state.owner is not None
    assert not cleanup_state.owner.closed
    assert renderer._consumer_task is consumer
    assert renderer._active_job is not None
    assert renderer._active_process is cleanup_state.process

    await asyncio.wait_for(renderer.close(), timeout=2)

    assert supervisor_reap_calls == _RETRY_CALL_COUNT
    assert cleanup_state.owner.closed
    assert cleanup_state.process.returncode is not None
    assert renderer._active_job is None
    assert renderer._active_process is None
    assert renderer._consumer_task is None
    assert renderer._shutdown_task is None
    assert _fd_count() == baseline_fds
    assert asyncio.all_tasks() == baseline_tasks


_ARGS = """
import array
import argparse
import ctypes
import os
import signal
import socket
import struct
import sys
parser = argparse.ArgumentParser()
parser.add_argument("--status-fd", type=int, required=True)
parser.add_argument("--presence-fd", type=int, required=True)
parser.add_argument("--authorization-fd", type=int, required=True)
parser.add_argument("--startup-report-fd", type=int, required=True)
parser.add_argument("command", nargs=argparse.REMAINDER)
args = parser.parse_args()


def send_keeper_report(keeper_pid, report_target_pid=None):
    pidfd = None
    try:
        ancillary = []
        if sys.platform.startswith('linux'):
            pidfd = os.pidfd_open(keeper_pid if report_target_pid is None else report_target_pid)
            ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [pidfd]))]
        report_socket = socket.socket(fileno=args.startup_report_fd)
        try:
            report_socket.sendmsg([struct.pack('!i', keeper_pid)], ancillary)
        finally:
            report_socket.detach()
    finally:
        if pidfd is not None:
            os.close(pidfd)


def arm_keeper_death_signal():
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), 'PR_SET_PDEATHSIG failed')
    if os.getppid() == 1:
        raise SystemExit(1)
"""


@pytest.mark.asyncio
async def test_deadline_expired_after_keeper_report_blocks_authorization(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    marker = tmp_path / "late-authorization-worker-ran"
    program = (
        _ARGS
        + """
keeper_pid = os.fork()
if keeper_pid == 0:
    arm_keeper_death_signal()
    while True:
        signal.pause()
send_keeper_report(keeper_pid)
os.read(args.authorization_fd, 1)
"""
    )
    original_read = process_module.read_keeper_report
    authorization_calls: list[int] = []

    async def delayed_read(
        reader: socket.socket,
        deadline: float,
    ) -> KeeperStartupReport:
        report = await original_read(reader, deadline)
        await asyncio.sleep(0.02)
        return report

    monkeypatch.setattr(process_module, "SENTINEL_PROGRAM", program)
    monkeypatch.setattr(process_module, "read_keeper_report", delayed_read)
    monkeypatch.setattr(process_module, "verify_execution_namespace_init", lambda pid: None)
    monkeypatch.setattr(
        process_module,
        "_authorize_sentinel",
        authorization_calls.append,
    )
    baseline_fds = _fd_count()
    renderer = L1Renderer(
        RendererLimits(wall_time_seconds=0.01),
        _worker_command=(
            sys.executable,
            "-c",
            "from pathlib import Path\n" + f"Path({str(marker)!r}).write_text('ran')",
        ),
    )

    with pytest.raises(RendererError) as error:
        await renderer.parse_yaml("value: late-authorization\n")
    await renderer.close()

    assert error.value.code is ErrorCode.TIMEOUT
    assert authorization_calls == []
    assert not marker.exists()
    assert renderer._active_process is None
    assert renderer._consumer_task is None
    assert _fd_count() == baseline_fds


@pytest.mark.asyncio
async def test_premature_startup_eof_maps_to_unavailable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    await _run_failed_startup(tmp_path, monkeypatch, _ARGS)


@pytest.mark.asyncio
async def test_malformed_keeper_pid_maps_to_unavailable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    program = (
        _ARGS
        + """
keeper_pid = os.fork()
if keeper_pid == 0:
    arm_keeper_death_signal()
    while True:
        signal.pause()
send_keeper_report(1, keeper_pid)
"""
    )
    await _run_failed_startup(tmp_path, monkeypatch, program)


@pytest.mark.asyncio
async def test_malformed_worker_marker_maps_to_unavailable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    program = (
        _ARGS
        + """
keeper_pid = os.fork()
if keeper_pid == 0:
    arm_keeper_death_signal()
    while True:
        signal.pause()
send_keeper_report(keeper_pid)
if os.read(args.authorization_fd, 1) != b'A':
    os.kill(keeper_pid, signal.SIGKILL)
    raise SystemExit(3)
os.write(args.startup_report_fd, b'X')
os.kill(keeper_pid, signal.SIGKILL)
os.waitpid(keeper_pid, 0)
"""
    )
    await _run_failed_startup(tmp_path, monkeypatch, program)
