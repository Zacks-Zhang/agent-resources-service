from __future__ import annotations

import asyncio
import os
import signal
import sys
from typing import cast

import pytest

from ars.plugin_runtime.l1.renderer import ErrorCode, L1Renderer, RendererError
from ars.plugin_runtime.l1.renderer import execution as execution_module
from ars.plugin_runtime.l1.renderer import process as process_module
from ars.plugin_runtime.l1.renderer.execution import cleanup_execution
from ars.plugin_runtime.l1.renderer.process import ProcessGroupSentinel


def _fd_count() -> int:
    path = "/proc/self/fd" if os.path.exists("/proc/self/fd") else "/dev/fd"
    return len(os.listdir(path))


def _children(pid: int) -> list[int]:
    path = f"/proc/{pid}/task/{pid}/children"
    if not os.path.exists(path):
        return []
    with open(path, encoding="ascii") as stream:
        return [int(value) for value in stream.read().split()]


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

    with pytest.raises(RuntimeError, match="missing its group sentinel"):
        await cleanup_execution(cast(asyncio.subprocess.Process, object()), None, None, None)

    process = cast(asyncio.subprocess.Process, object())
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


@pytest.mark.asyncio
async def test_spawn_boundary_failure_closes_pipes_and_kills_sentinel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    renderer = L1Renderer(_worker_command=(sys.executable, "-c", "import time; time.sleep(30)"))
    baseline_fds = _fd_count()
    kill_calls: list[tuple[int, int]] = []
    original_killpg = process_module.os.killpg

    def recording_killpg(pgid: int, signum: int) -> None:
        kill_calls.append((pgid, signum))
        original_killpg(pgid, signum)

    def fail_bind(process: object, presence_fd: int) -> ProcessGroupSentinel:
        del process, presence_fd
        raise RuntimeError("bind failed")

    monkeypatch.setattr(process_module.os, "killpg", recording_killpg)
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

    assert len(kill_calls) == 1
    assert kill_calls[0][1] is signal.SIGKILL
    assert _fd_count() == baseline_fds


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
    original_killpg = process_module.os.killpg

    def recording_killpg(pgid: int, signum: int) -> None:
        kill_calls.append((pgid, signum))
        original_killpg(pgid, signum)

    monkeypatch.setattr(process_module.os, "killpg", recording_killpg)
    first = asyncio.create_task(renderer.close())
    second = asyncio.create_task(renderer.close())
    await asyncio.gather(first, second)
    with pytest.raises(RendererError) as rejected:
        await call
    await renderer.close()

    assert rejected.value.code is ErrorCode.UNAVAILABLE
    assert kill_calls == [(sentinel_pid, signal.SIGKILL)]
    assert renderer._active_process is None
    assert renderer._active_job is None
    assert renderer._consumer_task is None
    assert _fd_count() == baseline_fds
