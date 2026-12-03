from __future__ import annotations

import asyncio
import contextlib
import os
import signal
import sys
import time
from pathlib import Path
from typing import Any, cast

import pytest
from integration.l1_renderer.ci_adapter import github_actions_without_real_reaper

from ars.plugin_runtime.l1.renderer import ErrorCode, L1Renderer, RendererError, RendererLimits
from ars.plugin_runtime.l1.renderer import execution as execution_module
from ars.plugin_runtime.l1.renderer import process as process_module
from ars.plugin_runtime.l1.renderer import process_group as group_module
from ars.plugin_runtime.l1.renderer.execution import cleanup_execution
from ars.plugin_runtime.l1.renderer.namespace_scan import NamespaceScanner
from ars.plugin_runtime.l1.renderer.process_group import (
    ProcessGroupSentinel,
    kill_owned_process_group,
    reap_process,
    wait_process_group_gone,
)

_MIN_HEARTBEATS = 3
_POST_AUTH_DEADLINE_SECONDS = 1.5
_PUBLIC_CLEANUP_SECONDS = 2
_ANCHOR_SIGNAL_COUNT = 2
_ZOMBIE_CHILD_COUNT = 32


def _fd_count() -> int:
    path = "/proc/self/fd" if os.path.exists("/proc/self/fd") else "/dev/fd"
    return len(os.listdir(path))


def _children(pid: int) -> list[int]:
    path = f"/proc/{pid}/task/{pid}/children"
    if not os.path.exists(path):
        return []
    with open(path, encoding="ascii") as stream:
        return [int(value) for value in stream.read().split()]


def _descendants(pid: int) -> list[int]:
    found: list[int] = []
    pending = [pid]
    while pending:
        current = pending.pop()
        nested = _children(current)
        found.extend(nested)
        pending.extend(nested)
    return found


def _pid_exists(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def _group_exists(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    return True


def _descendant_tree_command(pid_file: Path) -> tuple[str, ...]:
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
    Path({str(pid_file)!r}).write_text(
        f"{{worker_pid}} {{os.getpid()}} {{grandchild_pid}}",
        encoding="ascii",
    )
    time.sleep(30)
    os._exit(0)
time.sleep(30)
"""
    return (sys.executable, "-c", code)


def _timeout_tree_command(pid_file: Path) -> tuple[str, ...]:
    code = f"""
import os
import sys
import time
from pathlib import Path

sys.stdin.buffer.readline()
worker_pid = os.getpid()
read_fd, write_fd = os.pipe()
child_pid = os.fork()
if child_pid == 0:
    os.close(read_fd)
    grandchild_pid = os.fork()
    if grandchild_pid == 0:
        os.close(write_fd)
        time.sleep(30)
        os._exit(0)
    os.write(write_fd, f"{{os.getpid()}} {{grandchild_pid}}".encode("ascii"))
    os.close(write_fd)
    time.sleep(30)
    os._exit(0)
os.close(write_fd)
child_info = os.read(read_fd, 128).decode("ascii").split()
os.close(read_fd)
zombie_pids = []
for _ in range({_ZOMBIE_CHILD_COUNT}):
    zombie_pid = os.fork()
    if zombie_pid == 0:
        os._exit(0)
    zombie_pids.append(zombie_pid)
Path({str(pid_file)!r}).write_text(
    " ".join(str(pid) for pid in [worker_pid, *child_info, *zombie_pids]),
    encoding="ascii",
)
time.sleep(30)
"""
    return (sys.executable, "-c", code)


async def _wait_marker(path: Path) -> None:
    for _ in range(200):
        if path.exists():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("descendant process tree did not report readiness")


async def _wait_child(pid: int) -> int:
    for _ in range(200):
        values = _children(pid)
        if values:
            return values[0]
        await asyncio.sleep(0.01)
    raise AssertionError(f"child of PID {pid} did not start")


async def _wait_host_descendant_tree(
    sentinel_pid: int,
    marker: Path,
) -> tuple[int, int, int]:
    await _wait_marker(marker)
    keeper_pid = await _wait_child(sentinel_pid)
    worker_pid = await _wait_child(keeper_pid)
    child_pid = await _wait_child(worker_pid)
    grandchild_pid = await _wait_child(child_pid)
    return worker_pid, child_pid, grandchild_pid


async def _wait_active_pid(renderer: L1Renderer) -> int:
    for _ in range(200):
        process = renderer._active_process
        if process is not None:
            return process.pid
        await asyncio.sleep(0.01)
    raise AssertionError("worker did not start")


def _namespace_members(inode: int) -> list[int]:
    members: list[int] = []
    with os.scandir("/proc") as entries:
        for entry in entries:
            if not entry.name.isdecimal():
                continue
            try:
                if os.stat(f"{entry.path}/ns/pid").st_ino == inode:
                    members.append(int(entry.name))
            except OSError:
                continue
    return members


def _assert_cancelled_close_clean(
    renderer: L1Renderer,
    identities: tuple[int, int, int, int],
    namespace_inode: int,
    baseline_fds: int,
    baseline_tasks: set[asyncio.Task[object]],
) -> None:
    sentinel_pid, worker_pid, child_pid, grandchild_pid = identities
    assert not _pid_exists(worker_pid)
    assert not _pid_exists(child_pid)
    assert not _pid_exists(grandchild_pid)
    assert not _group_exists(sentinel_pid)
    assert _namespace_members(namespace_inode) == []
    assert renderer._active_process is None
    assert renderer._active_job is None
    assert renderer._consumer_task is None
    assert renderer._shutdown_task is None
    assert _fd_count() == baseline_fds
    assert asyncio.all_tasks() == baseline_tasks


@pytest.fixture
def slow_start_sentinel(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[Path, Path]:
    started = tmp_path / "sentinel-started"
    worker_ran = tmp_path / "slow-start-worker-ran"
    program = f"""
import argparse
import time
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("--status-fd", type=int, required=True)
parser.add_argument("--presence-fd", type=int, required=True)
parser.add_argument("--authorization-fd", type=int, required=True)
parser.add_argument("--startup-report-fd", type=int, required=True)
parser.add_argument("command", nargs=argparse.REMAINDER)
parser.parse_args()
Path({str(started)!r}).write_text("started")
time.sleep(30)
"""
    monkeypatch.setattr(process_module, "SENTINEL_PROGRAM", program)
    return started, worker_ran


@pytest.fixture
def post_authorization_stall_sentinel(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Path:
    worker_started = tmp_path / "post-authorization-worker-started"
    marker = 'write_all(args.startup_report_fd, b"W")'
    program = process_module.SENTINEL_PROGRAM.replace(marker, "signal.pause()")
    assert program != process_module.SENTINEL_PROGRAM
    monkeypatch.setattr(process_module, "SENTINEL_PROGRAM", program)
    return worker_started


async def _kill_leftover_group(pgid: int) -> None:
    with contextlib.suppress(ProcessLookupError):
        os.killpg(pgid, signal.SIGKILL)
    for _ in range(200):
        if not _group_exists(pgid):
            return
        await asyncio.sleep(0.01)
    raise AssertionError("test cleanup could not remove process group")


def test_close_on_exec_pipe_uses_pipe2_when_available(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        process_module.os,
        "pipe2",
        lambda flags: (10, 11) if flags == process_module.os.O_CLOEXEC else (0, 0),
        raising=False,
    )
    assert process_module._close_on_exec_pipe() == (10, 11)


def test_close_on_exec_pipe_falls_back_when_pipe2_is_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(process_module.os, "pipe2", None, raising=False)
    monkeypatch.setattr(process_module.os, "pipe", lambda: (12, 13))

    assert process_module._close_on_exec_pipe() == (12, 13)


@pytest.mark.asyncio
async def test_cleanup_requires_the_owned_group_and_closes_empty_cases(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    closed: list[int] = []
    owner = ProcessGroupSentinel(-1, -1, None)
    monkeypatch.setattr(ProcessGroupSentinel, "close", lambda self: closed.append(1))
    await cleanup_execution(None, owner, None, None)
    assert closed == [1]

    process = cast(asyncio.subprocess.Process, object())
    direct_reaped: list[asyncio.subprocess.Process] = []

    async def record_direct_reap(selected_process: asyncio.subprocess.Process) -> None:
        direct_reaped.append(selected_process)

    monkeypatch.setattr(execution_module, "wait_process_reaped", record_direct_reap)
    await cleanup_execution(process, None, None, None)
    assert direct_reaped == [process]

    owned = ProcessGroupSentinel(-1, -1, None)
    reaped: list[tuple[object, ProcessGroupSentinel]] = []

    async def record_reap(
        selected_process: asyncio.subprocess.Process,
        selected_owner: ProcessGroupSentinel,
    ) -> None:
        reaped.append((selected_process, selected_owner))

    monkeypatch.setattr(execution_module, "reap_process", record_reap)
    await cleanup_execution(process, owned, None, None)
    assert reaped == [(process, owned)]

    exchange = asyncio.create_task(asyncio.sleep(0))
    settled: list[tuple[object, object, object, float]] = []

    async def record_settle(
        selected_process: asyncio.subprocess.Process,
        selected_owner: ProcessGroupSentinel,
        selected_exchange: asyncio.Task[object],
        timeout_seconds: float,
    ) -> None:
        settled.append((selected_process, selected_owner, selected_exchange, timeout_seconds))

    monkeypatch.setattr(execution_module, "settle_exchange", record_settle)
    await cleanup_execution(process, owned, exchange, None)
    assert settled == [(process, owned, exchange, execution_module.CLEANUP_SECONDS)]


@pytest.mark.asyncio
async def test_spawn_boundary_failure_closes_pipes_and_kills_sentinel(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    marker = tmp_path / "bind-failure-worker-ran"
    worker = f"Path({str(marker)!r}).write_text('ran')"
    renderer = L1Renderer(
        _worker_command=(sys.executable, "-c", "from pathlib import Path\n" + worker)
    )
    baseline_fds = _fd_count()
    kill_calls: list[tuple[int, int]] = []
    presence_fds: list[int] = []
    close_calls: list[int] = []
    original_killpg = process_module.os.killpg
    original_close = process_module.os.close

    def recording_killpg(pgid: int, signum: int) -> None:
        kill_calls.append((pgid, signum))
        original_killpg(pgid, signum)

    def fail_bind(
        process: object,
        presence_fd: int,
        keeper_pid: int | None = None,
    ) -> ProcessGroupSentinel:
        del process, keeper_pid
        presence_fds.append(presence_fd)
        process_module.os.close(presence_fd)
        raise RuntimeError("bind failed")

    def recording_close(fd: int) -> None:
        close_calls.append(fd)
        original_close(fd)

    monkeypatch.setattr(process_module.os, "killpg", recording_killpg)
    monkeypatch.setattr(process_module.os, "close", recording_close)
    monkeypatch.setattr(process_module, "bind_process_group", fail_bind)
    with pytest.raises(RuntimeError, match="bind failed"):
        await process_module.spawn_owned_worker(
            renderer._worker_command,
            {
                "PYTHONHASHSEED": "0",
                "PYTHONIOENCODING": "utf-8",
                "LANG": "C.UTF-8",
            },
            None,
        )
    await renderer.close()

    assert kill_calls == []
    assert not marker.exists()
    assert len(presence_fds) == 1
    assert close_calls.count(presence_fds[0]) == 1
    assert _fd_count() == baseline_fds


@pytest.mark.asyncio
async def test_authorization_failure_after_bind_reaps_waiting_sentinel(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    marker = tmp_path / "authorization-failure-worker-ran"
    baseline_fds = _fd_count()
    monkeypatch.setattr(
        process_module,
        "_authorize_sentinel",
        lambda fd: (_ for _ in ()).throw(OSError("authorization failed")),
    )

    with pytest.raises(OSError, match="authorization failed"):
        await process_module.spawn_owned_worker(
            (
                sys.executable,
                "-c",
                "from pathlib import Path\n" + f"Path({str(marker)!r}).write_text('ran')",
            ),
            {
                "PYTHONHASHSEED": "0",
                "PYTHONIOENCODING": "utf-8",
                "LANG": "C.UTF-8",
            },
            None,
        )

    assert not marker.exists()
    assert _fd_count() == baseline_fds


@pytest.mark.asyncio
@pytest.mark.skipif(
    not hasattr(os, "uname")
    or os.uname().sysname != "Linux"
    or github_actions_without_real_reaper(),
    reason="real keeper death cleanup requires Linux pidfd and docker-init",
)
async def test_keeper_death_with_live_sentinel_reaps_hanging_worker_bounded(
    tmp_path: Path,
) -> None:
    baseline_fds = _fd_count()
    worker_waiting = tmp_path / "keeper-death-worker-waiting"
    worker_code = (
        "import sys,time\nfrom pathlib import Path\n"
        "sys.stdin.buffer.readline()\n"
        f"Path({str(worker_waiting)!r}).write_text('waiting')\n"
        "time.sleep(30)"
    )
    renderer = L1Renderer(
        RendererLimits(wall_time_seconds=0.4),
        _worker_command=(sys.executable, "-c", worker_code),
    )
    call = asyncio.create_task(renderer.parse_yaml("value: keeper-death\n"))
    sentinel_pid = await _wait_active_pid(renderer)
    keeper_pid = await _wait_child(sentinel_pid)
    worker_pid = await _wait_child(keeper_pid)
    for _ in range(200):
        if worker_waiting.exists():
            break
        await asyncio.sleep(0.01)
    else:
        raise AssertionError("worker did not start waiting on renderer IPC")
    os.kill(keeper_pid, signal.SIGKILL)
    loop = asyncio.get_running_loop()
    public_started = loop.time()
    observed: dict[str, object] = {}
    try:
        with pytest.raises(RendererError) as public_error:
            await asyncio.wait_for(call, timeout=3)
        public_seconds = loop.time() - public_started
        close_started = loop.time()
        await asyncio.wait_for(renderer.close(), timeout=2)
        close_seconds = loop.time() - close_started
        observed = {
            "fds": _fd_count(),
            "sentinel": _pid_exists(sentinel_pid),
            "keeper": _pid_exists(keeper_pid),
            "worker": _pid_exists(worker_pid),
            "group": _group_exists(sentinel_pid),
        }
    finally:
        if not call.done():
            call.cancel()
        await asyncio.gather(call, return_exceptions=True)
        with contextlib.suppress(Exception):
            await asyncio.wait_for(renderer.close(), timeout=2)
        await _kill_leftover_group(sentinel_pid)

    assert public_error.value.code is ErrorCode.WORKER_CRASHED
    assert public_seconds < _PUBLIC_CLEANUP_SECONDS
    assert close_seconds < 1
    assert observed == {
        "fds": baseline_fds,
        "sentinel": False,
        "keeper": False,
        "worker": False,
        "group": False,
    }


@pytest.mark.asyncio
@pytest.mark.skipif(
    not hasattr(os, "uname") or os.uname().sysname != "Linux",
    reason="real slow-start sentinel cleanup requires Linux pidfd",
)
async def test_slow_start_sentinel_preserves_heartbeat_and_deadline(
    slow_start_sentinel: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sentinel_started, worker_marker = slow_start_sentinel
    baseline_fds = _fd_count()
    sentinel_pids: list[int] = []
    original_spawn = process_module.asyncio.create_subprocess_exec

    async def recording_spawn(*args: Any, **kwargs: Any) -> asyncio.subprocess.Process:
        spawned = await original_spawn(*args, **kwargs)
        sentinel_pids.append(spawned.pid)
        return spawned

    monkeypatch.setattr(process_module.asyncio, "create_subprocess_exec", recording_spawn)
    renderer = L1Renderer(
        RendererLimits(wall_time_seconds=0.2),
        _worker_command=(
            sys.executable,
            "-c",
            "from pathlib import Path\n" + f"Path({str(worker_marker)!r}).write_text('ran')",
        ),
    )
    heartbeat = 0
    stop = asyncio.Event()

    async def beat() -> None:
        nonlocal heartbeat
        while not stop.is_set():
            heartbeat += 1
            await asyncio.sleep(0.02)

    beat_task = asyncio.create_task(beat())
    loop = asyncio.get_running_loop()
    started = loop.time()
    try:
        with pytest.raises(RendererError) as public_error:
            await asyncio.wait_for(renderer.parse_yaml("value: slow\n"), timeout=1.5)
        elapsed = loop.time() - started
        close_started = loop.time()
        await asyncio.wait_for(renderer.close(), timeout=1.5)
        close_seconds = loop.time() - close_started
    finally:
        stop.set()
        await asyncio.gather(beat_task)
        with contextlib.suppress(Exception):
            await asyncio.wait_for(renderer.close(), timeout=1.5)
        if sentinel_pids:
            with contextlib.suppress(ProcessLookupError):
                os.kill(sentinel_pids[0], signal.SIGKILL)

    assert public_error.value.code is ErrorCode.TIMEOUT
    assert elapsed < 1
    assert close_seconds < 1
    assert heartbeat >= _MIN_HEARTBEATS
    assert sentinel_started.exists()
    assert not worker_marker.exists()
    assert renderer._active_process is None
    assert renderer._consumer_task is None
    assert sentinel_pids
    assert not _pid_exists(sentinel_pids[0])
    assert not _group_exists(sentinel_pids[0])
    assert _fd_count() == baseline_fds


@pytest.mark.asyncio
@pytest.mark.skipif(
    not hasattr(os, "uname")
    or os.uname().sysname != "Linux"
    or github_actions_without_real_reaper(),
    reason="authorization-after startup cleanup requires Linux pidfd and docker-init",
)
async def test_authorization_before_missing_worker_marker_is_bounded(
    tmp_path: Path,
    post_authorization_stall_sentinel: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    del post_authorization_stall_sentinel
    baseline_fds = _fd_count()
    marker = tmp_path / "authorization-before-marker-worker-ran"
    renderer = L1Renderer(
        RendererLimits(wall_time_seconds=1.0),
        _worker_command=(
            sys.executable,
            "-c",
            "import time\nfrom pathlib import Path\n"
            + f"Path({str(marker)!r}).write_text('ran')\n"
            + "time.sleep(30)",
        ),
    )
    sentinel_pids: list[int] = []
    original_spawn = process_module.asyncio.create_subprocess_exec

    async def recording_spawn(*args: Any, **kwargs: Any) -> asyncio.subprocess.Process:
        spawned = await original_spawn(*args, **kwargs)
        sentinel_pids.append(spawned.pid)
        return spawned

    monkeypatch.setattr(process_module.asyncio, "create_subprocess_exec", recording_spawn)
    loop = asyncio.get_running_loop()
    started = loop.time()
    with pytest.raises(RendererError) as public_error:
        await asyncio.wait_for(renderer.parse_yaml("value: after-auth\n"), timeout=2)
    elapsed = loop.time() - started
    for _ in range(100):
        if marker.exists():
            break
        await asyncio.sleep(0.01)
    close_started = loop.time()
    await asyncio.wait_for(renderer.close(), timeout=1.5)
    await asyncio.wait_for(renderer.close(), timeout=1.5)
    close_seconds = loop.time() - close_started

    assert public_error.value.code is ErrorCode.TIMEOUT
    assert elapsed < _POST_AUTH_DEADLINE_SECONDS
    assert close_seconds < 1
    assert marker.is_file()
    assert renderer._active_process is None
    assert renderer._active_job is None
    assert renderer._consumer_task is None
    assert sentinel_pids
    assert not _pid_exists(sentinel_pids[0])
    assert not _group_exists(sentinel_pids[0])
    assert _fd_count() == baseline_fds


@pytest.mark.asyncio
@pytest.mark.skipif(
    not hasattr(os, "uname") or os.uname().sysname != "Linux",
    reason="real Linux process-group polling requires /proc and killpg",
)
async def test_linux_group_gone_uses_pidfd_without_numeric_pgid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        "import time; time.sleep(30)",
        start_new_session=True,
    )
    presence_read, presence_write = os.pipe()
    os.close(presence_write)
    pidfd = group_module._open_pidfd(process.pid)
    owner = ProcessGroupSentinel(
        process.pid,
        presence_read,
        pidfd,
        keeper_pid=process.pid,
        keeper_pidfd=pidfd,
    )
    try:
        pgid_calls: list[tuple[int, int]] = []
        monkeypatch.setattr(
            process_module.os,
            "killpg",
            lambda pgid, signum: pgid_calls.append((pgid, signum)),
        )
        kill_owned_process_group(owner)
        assert await wait_process_group_gone(owner, timeout_seconds=1)
        assert pgid_calls == []
    finally:
        await process.wait()
        owner.close()


@pytest.mark.asyncio
@pytest.mark.skipif(
    not hasattr(os, "uname") or os.uname().sysname != "Linux",
    reason="Linux pidfd is a production identity prerequisite",
)
async def test_linux_missing_pidfd_fails_request_and_reaps_sentinel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    baseline_fds = _fd_count()
    monkeypatch.setattr(
        group_module,
        "_open_pidfd",
        lambda pid: (_ for _ in ()).throw(OSError(group_module.errno.ENOTSUP)),
    )
    renderer = L1Renderer(_worker_command=(sys.executable, "-c", "import time; time.sleep(30)"))

    with pytest.raises(RendererError) as error:
        await renderer.parse_yaml("value: pidfd\n")
    await renderer.close()
    await renderer.close()

    assert error.value.code is ErrorCode.UNAVAILABLE, repr(error.value.__cause__)
    assert renderer._active_process is None
    assert renderer._consumer_task is None
    assert _fd_count() == baseline_fds


@pytest.mark.asyncio
@pytest.mark.skipif(
    not hasattr(os, "uname") or os.uname().sysname != "Linux",
    reason="Linux pidfd authorization ordering requires kernel process groups",
)
@pytest.mark.parametrize(
    "error",
    [OSError(group_module.errno.ENOTSUP), PermissionError()],
)
async def test_pidfd_failure_precedes_worker_execution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    error: OSError,
) -> None:
    marker = tmp_path / "worker-ran"
    baseline_fds = _fd_count()
    worker = f"Path({str(marker)!r}).write_text('ran'); raise SystemExit(0)"
    renderer = L1Renderer(
        _worker_command=(sys.executable, "-c", "from pathlib import Path\n" + worker)
    )

    def delayed_pidfd_failure(pid: int) -> int:
        del pid
        time.sleep(0.2)
        raise error

    monkeypatch.setattr(group_module, "_open_pidfd", delayed_pidfd_failure)
    with pytest.raises(RendererError) as public_error:
        await renderer.parse_yaml("value: must-not-run\n")
    await renderer.close()
    await renderer.close()

    assert public_error.value.code is ErrorCode.UNAVAILABLE
    assert not marker.exists()
    assert renderer._active_process is None
    assert renderer._consumer_task is None
    assert _fd_count() == baseline_fds


@pytest.mark.asyncio
@pytest.mark.skipif(
    not hasattr(os, "uname")
    or os.uname().sysname != "Linux"
    or github_actions_without_real_reaper(),
    reason="dead-sentinel PGID reuse regression requires Linux pidfd",
)
async def test_dead_sentinel_and_presence_eof_never_touch_numeric_pgid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        "import time; time.sleep(30)",
        start_new_session=True,
    )
    pidfd = group_module._open_pidfd(process.pid)
    presence_read, presence_write = os.pipe()
    os.close(presence_write)
    owner = ProcessGroupSentinel(
        process.pid,
        presence_read,
        pidfd,
        keeper_pid=process.pid,
        keeper_pidfd=pidfd,
    )
    os.kill(process.pid, signal.SIGKILL)
    await process.wait()

    pgid_calls: list[tuple[int, int]] = []
    monkeypatch.setattr(
        process_module.os,
        "killpg",
        lambda pgid, signum: pgid_calls.append((pgid, signum)),
    )
    await reap_process(process, owner)

    assert pgid_calls == []


@pytest.mark.asyncio
@pytest.mark.skipif(
    not hasattr(os, "uname") or os.uname().sysname != "Linux",
    reason="deterministic group-sentinel child inspection requires Linux procfs",
)
async def test_successful_reaped_leader_never_touches_a_reused_numeric_pgid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    worker = (
        "import sys,time; sys.stdin.buffer.readline(); time.sleep(0.1); "
        'sys.stdout.write(\'{"event":"result","value":"ok"}\\n\'); '
        "sys.stdout.flush()"
    )
    renderer = L1Renderer(_worker_command=(sys.executable, "-c", worker))
    call = asyncio.create_task(renderer.parse_yaml("value: ok\n"))
    for _ in range(200):
        process = renderer._active_process
        if process is not None:
            break
        await asyncio.sleep(0.01)
    else:
        raise AssertionError("worker did not start")

    sentinel_pid = process.pid
    worker_pid = 0
    for _ in range(200):
        values = _children(sentinel_pid)
        if values:
            worker_pid = values[0]
            break
        await asyncio.sleep(0.005)
    else:
        raise AssertionError("worker child did not start under the group sentinel")

    stale_signals: list[tuple[int, int]] = []
    original_killpg = process_module.os.killpg

    def guarded_killpg(pgid: int, signum: int) -> None:
        if pgid == worker_pid:
            stale_signals.append((pgid, signum))
            return
        original_killpg(pgid, signum)

    monkeypatch.setattr(process_module.os, "killpg", guarded_killpg)
    observed_error: ErrorCode | None = None
    result: object = None
    try:
        result = await asyncio.wait_for(call, timeout=2)
    except RendererError as error:
        observed_error = error.code
    finally:
        await renderer.close()

    assert stale_signals == []
    assert observed_error is None, f"stale_signals={stale_signals!r}"
    assert result == "ok"
    assert sentinel_pid > 0
    assert worker_pid > 0
    assert worker_pid != sentinel_pid


@pytest.mark.asyncio
async def test_concurrent_and_repeated_close_observably_reap_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    worker = "import sys,time; sys.stdin.buffer.readline(); time.sleep(30)"
    renderer = L1Renderer(_worker_command=(sys.executable, "-c", worker))
    baseline_fds = _fd_count()
    call = asyncio.create_task(renderer.parse_yaml("value: close\n"))
    for _ in range(200):
        process = renderer._active_process
        if process is not None:
            break
        await asyncio.sleep(0.01)
    else:
        raise AssertionError("worker did not start")

    sentinel_pid = process.pid
    kill_calls: list[tuple[int, int]] = []
    pidfd_calls: list[tuple[int, int]] = []
    original_killpg = process_module.os.killpg

    def recording_killpg(pgid: int, signum: int) -> None:
        kill_calls.append((pgid, signum))
        original_killpg(pgid, signum)

    monkeypatch.setattr(process_module.os, "killpg", recording_killpg)
    original_pidfd_signal = group_module._send_pidfd_signal

    def recording_pidfd_signal(pidfd: int) -> None:
        pidfd_calls.append((pidfd, signal.SIGKILL))
        original_pidfd_signal(pidfd)

    monkeypatch.setattr(
        group_module,
        "_send_pidfd_signal",
        recording_pidfd_signal,
    )
    first = asyncio.create_task(renderer.close())
    second = asyncio.create_task(renderer.close())
    await asyncio.gather(first, second)
    with pytest.raises(RendererError) as rejected:
        await call
    await renderer.close()

    assert rejected.value.code is ErrorCode.UNAVAILABLE
    if sys.platform.startswith("linux") and not github_actions_without_real_reaper():
        assert kill_calls == []
        assert len(pidfd_calls) == _ANCHOR_SIGNAL_COUNT
        assert all(signum == signal.SIGKILL for _, signum in pidfd_calls)
    else:
        assert len(kill_calls) == 1
        assert kill_calls[0] == (sentinel_pid, signal.SIGKILL)
        assert pidfd_calls == []
    assert renderer._active_process is None
    assert renderer._active_job is None
    assert renderer._consumer_task is None
    assert _fd_count() == baseline_fds


@pytest.mark.asyncio
@pytest.mark.parametrize("pause_stage", ["before_kill", "after_kill"])
@pytest.mark.skipif(
    not sys.platform.startswith("linux") or github_actions_without_real_reaper(),
    reason="real cancelled-close cleanup requires Linux with a verified reaper",
)
async def test_cancelled_close_retries_real_cleanup_at_each_stage(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    pause_stage: str,
) -> None:
    baseline_fds = _fd_count()
    baseline_tasks = set(asyncio.all_tasks())
    marker = tmp_path / "tree"
    renderer = L1Renderer(_worker_command=_descendant_tree_command(marker))
    call = asyncio.create_task(renderer.parse_yaml("value: tree\n"))
    sentinel_pid = await _wait_active_pid(renderer)
    worker_pid, child_pid, grandchild_pid = await _wait_host_descendant_tree(
        sentinel_pid,
        marker,
    )
    namespace_inode = os.stat(f"/proc/{worker_pid}/ns/pid").st_ino
    cleanup_started = asyncio.Event()
    release_cleanup = asyncio.Event()
    original_settle = execution_module.settle_exchange
    original_group_wait = group_module.wait_process_group_gone

    async def paused_settle(
        process: asyncio.subprocess.Process,
        owner: ProcessGroupSentinel,
        exchange: asyncio.Task[object],
        timeout_seconds: float,
        *,
        namespace_scanner: NamespaceScanner | None = None,
    ) -> None:
        cleanup_started.set()
        await release_cleanup.wait()
        await original_settle(
            process,
            owner,
            exchange,
            timeout_seconds,
            namespace_scanner=namespace_scanner,
        )

    async def paused_group_wait(
        owner: ProcessGroupSentinel,
        *,
        timeout_seconds: float = group_module.GROUP_WAIT_SECONDS,
        namespace_scanner: NamespaceScanner | None = None,
    ) -> bool:
        cleanup_started.set()
        await release_cleanup.wait()
        return await original_group_wait(
            owner,
            timeout_seconds=timeout_seconds,
            namespace_scanner=namespace_scanner,
        )

    if pause_stage == "before_kill":
        monkeypatch.setattr(execution_module, "settle_exchange", paused_settle)
    else:
        monkeypatch.setattr(group_module, "wait_process_group_gone", paused_group_wait)

    first_close = asyncio.create_task(renderer.close())
    await asyncio.wait_for(cleanup_started.wait(), timeout=2)
    consumer = renderer._consumer_task
    shutdown = renderer._shutdown_task
    assert consumer is not None and shutdown is not None
    first_close.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first_close
    assert not consumer.cancelled()
    assert not shutdown.done()
    assert renderer._consumer_task is consumer
    assert renderer._shutdown_task is shutdown
    assert renderer._active_process is not None

    second_close = asyncio.create_task(renderer.close())
    release_cleanup.set()
    await asyncio.wait_for(second_close, timeout=4)
    with pytest.raises(RendererError) as rejected:
        await call
    await renderer.close()
    await asyncio.sleep(0)

    assert rejected.value.code is ErrorCode.UNAVAILABLE
    _assert_cancelled_close_clean(
        renderer,
        (sentinel_pid, worker_pid, child_pid, grandchild_pid),
        namespace_inode,
        baseline_fds,
        baseline_tasks,
    )


@pytest.mark.asyncio
@pytest.mark.skipif(
    not hasattr(os, "uname")
    or os.uname().sysname != "Linux"
    or github_actions_without_real_reaper(),
    reason="real sentinel-only kill and descendant inspection require Linux",
)
async def test_direct_sentinel_death_still_kills_bound_group(
    tmp_path: Path,
) -> None:
    baseline_fds = _fd_count()
    renderer = L1Renderer(
        RendererLimits(wall_time_seconds=0.5),
        _worker_command=_descendant_tree_command(tmp_path / "tree"),
    )
    call = asyncio.create_task(renderer.parse_yaml("value: tree\n"))
    sentinel_pid = await _wait_active_pid(renderer)
    worker_pid, child_pid, grandchild_pid = await _wait_host_descendant_tree(
        sentinel_pid,
        tmp_path / "tree",
    )

    os.kill(sentinel_pid, signal.SIGKILL)
    try:
        with pytest.raises(RendererError) as public_error:
            await asyncio.wait_for(call, timeout=3)
        before_close = {
            "fds": _fd_count(),
            "worker": _pid_exists(worker_pid),
            "child": _pid_exists(child_pid),
            "grandchild": _pid_exists(grandchild_pid),
            "group": _group_exists(sentinel_pid),
        }
        close_errors: list[Exception] = []
        for _ in range(2):
            try:
                await renderer.close()
            except Exception as error:
                close_errors.append(error)
        after_close = {
            "fds": _fd_count(),
            "worker": _pid_exists(worker_pid),
            "child": _pid_exists(child_pid),
            "grandchild": _pid_exists(grandchild_pid),
            "group": _group_exists(sentinel_pid),
        }
    finally:
        await _kill_leftover_group(sentinel_pid)
        await renderer.close()

    assert before_close == {
        "fds": baseline_fds,
        "worker": False,
        "child": False,
        "grandchild": False,
        "group": False,
    }
    assert after_close == before_close
    assert close_errors == []
    assert public_error.value.code is ErrorCode.TIMEOUT


@pytest.mark.asyncio
@pytest.mark.skipif(
    not hasattr(os, "uname")
    or os.uname().sysname != "Linux"
    or github_actions_without_real_reaper(),
    reason="multi-level process-group disappearance requires Linux",
)
async def test_timeout_waits_for_multilevel_descendants_to_disappear(
    tmp_path: Path,
) -> None:
    baseline_fds = _fd_count()
    renderer = L1Renderer(
        RendererLimits(wall_time_seconds=0.5),
        _worker_command=_timeout_tree_command(tmp_path / "tree"),
    )
    call = asyncio.create_task(renderer.parse_yaml("value: tree\n"))
    sentinel_pid = await _wait_active_pid(renderer)
    await _wait_marker(tmp_path / "tree")
    pids = _descendants(sentinel_pid)
    assert len(pids) >= _ZOMBIE_CHILD_COUNT + 4

    try:
        with pytest.raises(RendererError) as public_error:
            await asyncio.wait_for(call, timeout=3)
        before_close = {
            "fds": _fd_count(),
            "pids": [_pid_exists(pid) for pid in pids],
            "group": _group_exists(sentinel_pid),
        }
        await renderer.close()
        after_close = {
            "fds": _fd_count(),
            "pids": [_pid_exists(pid) for pid in pids],
            "group": _group_exists(sentinel_pid),
        }
    finally:
        await _kill_leftover_group(sentinel_pid)
        await renderer.close()

    assert public_error.value.code is ErrorCode.TIMEOUT
    assert before_close == {
        "fds": baseline_fds,
        "pids": [False] * len(pids),
        "group": False,
    }
    assert after_close == before_close
