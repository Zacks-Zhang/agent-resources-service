from __future__ import annotations

import asyncio
import os
import sys
import time
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from typing import Any, cast

import pytest
from integration.l1_renderer.ci_adapter import github_actions_without_real_reaper

from ars.plugin_runtime.l1.renderer import ErrorCode, L1Renderer, RendererError, RendererLimits

MALFORMED = (
    'import sys; sys.stdin.buffer.readline(); sys.stdout.write("not-json\\n"); sys.stdout.flush()'
)
NONZERO = (
    "import sys; sys.stdin.buffer.readline(); "
    'sys.stdout.write(\'{"event":"result","value":1}\\n\'); '
    "sys.stdout.flush(); raise SystemExit(7)"
)
OVERSIZED = (
    "import sys; sys.stdin.buffer.readline(); "
    'sys.stdout.write("x" * (1024 * 1024 + 8)); sys.stdout.flush()'
)
HANG = "import sys,time; sys.stdin.buffer.readline(); time.sleep(30)"
NO_OUTPUT = "import sys; sys.stdin.buffer.readline(); raise SystemExit(0)"
INVALID_EVENT = (
    "import sys; sys.stdin.buffer.readline(); "
    'sys.stdout.write(\'{"event":"chunk","data":"x"}\\n\'); sys.stdout.flush()'
)
MULTIPLE_RESULTS = (
    "import sys; sys.stdin.buffer.readline(); "
    'sys.stdout.write(\'{"event":"result","value":1}\\n\'); '
    'sys.stdout.write(\'{"event":"result","value":2}\\n\'); sys.stdout.flush()'
)
QUEUE_RETURN_SECONDS = 0.2
SINGLE_OUTPUT_OVERRUN = (
    "import json,sys,time; sys.stdin.buffer.readline(); time.sleep(0.2); "
    'print(json.dumps({"event":"start"}), flush=True); '
    'print(json.dumps({"event":"chunk","data":"x" * 65}), flush=True); '
    'print(json.dumps({"event":"end"}), flush=True); time.sleep(30)'
)
MULTI_OUTPUT_OVERRUN = """
import json
import sys
import time
sys.stdin.buffer.readline()
time.sleep(0.2)
print(json.dumps({"event": "start"}), flush=True)
for _ in range(3):
    print(json.dumps({"event": "chunk", "data": "x" * 30}), flush=True)
print(json.dumps({"event": "end"}), flush=True)
time.sleep(30)
"""
IPC_OVERRUN = (
    "import sys,time; sys.stdin.buffer.readline(); time.sleep(0.2); "
    'sys.stdout.write("x" * 1100); sys.stdout.flush(); time.sleep(30)'
)


def _command(code: str) -> tuple[str, ...]:
    return (sys.executable, "-c", code)


def _fd_count() -> int:
    path = "/proc/self/fd" if os.path.exists("/proc/self/fd") else "/dev/fd"
    return len(os.listdir(path))


def _assert_process_group_gone(pid: int) -> None:
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)
    if github_actions_without_real_reaper():
        return
    with pytest.raises(ProcessLookupError):
        os.killpg(pid, 0)


@asynccontextmanager
async def _active_pid(renderer: L1Renderer) -> AsyncGenerator[int]:
    for _ in range(200):
        process = renderer._active_process
        if process is not None:
            yield process.pid
            return
        await asyncio.sleep(0.01)
    raise AssertionError("worker did not start")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("code", "expected"),
    [
        (MALFORMED, ErrorCode.WORKER_CRASHED),
        (NONZERO, ErrorCode.WORKER_CRASHED),
        (OVERSIZED, ErrorCode.RESOURCE_EXHAUSTED),
        (NO_OUTPUT, ErrorCode.WORKER_CRASHED),
        (INVALID_EVENT, ErrorCode.WORKER_CRASHED),
        (MULTIPLE_RESULTS, ErrorCode.WORKER_CRASHED),
    ],
)
async def test_malformed_mixed_and_failed_ipc_is_sanitized(code: str, expected: ErrorCode) -> None:
    renderer = L1Renderer(
        RendererLimits(wall_time_seconds=0.5, ipc_bytes=1024 * 1024),
        _worker_command=_command(code),
    )
    async with renderer:
        with pytest.raises(RendererError) as error:
            await renderer.parse_yaml("value: ok\n")
    assert error.value.code is expected
    assert "not-json" not in str(error.value)
    assert renderer._active_process is None


@pytest.mark.asyncio
async def test_timeout_kills_pgid_reaps_child_and_closes_pipes() -> None:
    baseline = _fd_count()
    renderer = L1Renderer(
        RendererLimits(wall_time_seconds=0.2),
        _worker_command=_command(HANG),
    )
    pid = 0
    async with renderer:
        call = asyncio.create_task(renderer.parse_yaml("value: ok\n"))
        async with _active_pid(renderer) as active:
            pid = active
        with pytest.raises(RendererError) as error:
            await call
    assert error.value.code is ErrorCode.TIMEOUT
    assert pid > 0
    _assert_process_group_gone(pid)
    assert _fd_count() == baseline


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("code", "limits", "expected"),
    [
        (
            SINGLE_OUTPUT_OVERRUN,
            RendererLimits(wall_time_seconds=1, ipc_bytes=4096, output_bytes=64),
            ErrorCode.RESOURCE_EXHAUSTED,
        ),
        (
            MULTI_OUTPUT_OVERRUN,
            RendererLimits(wall_time_seconds=1, ipc_bytes=4096, output_bytes=64),
            ErrorCode.RESOURCE_EXHAUSTED,
        ),
        (
            IPC_OVERRUN,
            RendererLimits(wall_time_seconds=1, ipc_bytes=1024, output_bytes=512),
            ErrorCode.RESOURCE_EXHAUSTED,
        ),
    ],
)
async def test_single_and_cumulative_stream_overruns_kill_worker_group(
    code: str, limits: RendererLimits, expected: ErrorCode
) -> None:
    baseline = _fd_count()
    renderer = L1Renderer(limits, _worker_command=_command(code))
    call = asyncio.create_task(renderer.parse_yaml("value: ok\n"))
    async with _active_pid(renderer) as pid:
        with pytest.raises(RendererError) as error:
            await call
    await renderer.close()
    assert error.value.code is expected
    _assert_process_group_gone(pid)
    assert _fd_count() == baseline


@pytest.mark.asyncio
async def test_close_is_idempotent_kills_active_worker_and_fences_new_calls() -> None:
    renderer = L1Renderer(_worker_command=_command(HANG))
    call = asyncio.create_task(renderer.parse_yaml("value: ok\n"))
    async with _active_pid(renderer) as pid:
        await renderer.close()
    with pytest.raises(RendererError) as error:
        await call
    assert error.value.code is ErrorCode.UNAVAILABLE
    assert renderer._active_process is None
    _assert_process_group_gone(pid)
    await renderer.close()
    with pytest.raises(RendererError) as fenced:
        await renderer.parse_yaml("value: fenced\n")
    assert fenced.value.code is ErrorCode.UNAVAILABLE
    malformed_calls = [
        renderer.parse_yaml("\ud800"),
        renderer.parse_yaml("x" * 10_000),
        renderer.compile(cast(Any, 1)),
        renderer.compile("x" * 10_000),
        renderer.render(cast(Any, "not-compiled"), float("nan")),
    ]
    for call in malformed_calls:
        with pytest.raises(RendererError) as fenced_input:
            await call
        assert fenced_input.value.code is ErrorCode.UNAVAILABLE
    with pytest.raises(RendererError):
        async with renderer:
            pass


@pytest.mark.asyncio
async def test_call_cancellation_kills_process_group() -> None:
    renderer = L1Renderer(_worker_command=_command(HANG))
    call = asyncio.create_task(renderer.parse_yaml("value: ok\n"))
    async with _active_pid(renderer) as pid:
        call.cancel()
        with pytest.raises(asyncio.CancelledError):
            await call
        for _ in range(100):
            if renderer._active_process is None:
                break
            await asyncio.sleep(0.01)
    await renderer.close()
    _assert_process_group_gone(pid)


@pytest.mark.asyncio
async def test_queue_deadline_returns_unavailable_and_rejects_only_queued_job() -> None:
    renderer = L1Renderer(
        RendererLimits(
            queue_capacity=1,
            queue_wait_seconds=0.05,
            wall_time_seconds=1.0,
        ),
        _worker_command=_command(HANG),
    )
    first = asyncio.create_task(renderer.parse_yaml("value: first\n"))
    async with _active_pid(renderer):
        await asyncio.sleep(0)
        second = asyncio.create_task(renderer.parse_yaml("value: second\n"))
        await asyncio.sleep(0)
    started = time.monotonic()
    with pytest.raises(RendererError) as queued:
        await asyncio.wait_for(second, timeout=0.5)
    assert time.monotonic() - started < QUEUE_RETURN_SECONDS
    assert renderer._active_process is not None
    await renderer.close()
    with pytest.raises(RendererError) as first_error:
        await first
    assert queued.value.code is ErrorCode.UNAVAILABLE
    assert first_error.value.code is ErrorCode.UNAVAILABLE


@pytest.mark.asyncio
async def test_cancelled_queued_job_is_never_executed_after_dequeue() -> None:
    renderer = L1Renderer(
        RendererLimits(queue_capacity=1, wall_time_seconds=1.0),
        _worker_command=_command(HANG),
    )
    first = asyncio.create_task(renderer.parse_yaml("value: first\n"))
    async with _active_pid(renderer):
        queued = asyncio.create_task(renderer.parse_yaml("value: cancelled\n"))
        await asyncio.sleep(0)
        queued.cancel()
        with pytest.raises(asyncio.CancelledError):
            await queued
        assert renderer._queue.qsize() == 0
    await renderer.close()
    with pytest.raises(RendererError):
        await first
    assert renderer._active_process is None
    assert renderer._queue.qsize() == 0


@pytest.mark.asyncio
async def test_spawn_failure_is_unavailable() -> None:
    renderer = L1Renderer(_worker_command=("/definitely/missing/f10-worker",))
    async with renderer:
        with pytest.raises(RendererError) as error:
            await renderer.parse_yaml("value: ok\n")
    assert error.value.code is ErrorCode.UNAVAILABLE
