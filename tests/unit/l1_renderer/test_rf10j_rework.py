from __future__ import annotations

import asyncio
import os
import sys
import time
from pathlib import Path
from typing import cast

import pytest
from integration.l1_renderer.ci_adapter import github_actions_without_real_reaper

from ars.api.health import health
from ars.plugin_runtime.l1.renderer import L1Renderer, RendererError, namespace_scan
from ars.plugin_runtime.l1.renderer import process_group as group_module
from ars.plugin_runtime.l1.renderer.errors import ErrorCode
from ars.plugin_runtime.l1.renderer.namespace_scan import (
    SCAN_ERROR,
    SCAN_GONE,
    SCAN_STILL_PRESENT,
    NamespaceScanner,
)
from ars.plugin_runtime.l1.renderer.process_group import ProcessGroupCleanupError
from ars.plugin_runtime.l1.renderer.request import RendererRequest
from ars.plugin_runtime.l1.renderer.supervisor import _Job

_REAL_WAIT_PROCESS_GROUP_GONE = group_module.wait_process_group_gone

_MIN_SCAN_HEARTBEATS = 20
_SCANNER_CLOSE_CALLS = 2
_MAX_SCAN_GAP_SECONDS = 0.05
_SCAN_TIMEOUT_SECONDS = 0.3
_MAX_SCAN_TIMEOUT_ELAPSED = 0.6


def _job() -> _Job:
    loop = asyncio.get_running_loop()
    return _Job(
        request=RendererRequest("parse_yaml", source="value: ok\n"),
        future=loop.create_future(),
        queue_deadline=loop.time() + 1,
        execution_deadline=loop.time() + 1,
    )


def _pid_exists(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


async def _wait_for_file(path: Path, timeout: float = 2.0) -> int:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while loop.time() < deadline:
        try:
            return int(path.read_text())
        except (FileNotFoundError, ValueError):
            await asyncio.sleep(0.001)
    raise AssertionError(f"timed out waiting for {path}")


@pytest.mark.asyncio
async def test_execution_namespace_scan_is_isolated_from_the_event_loop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_scandir = group_module.os.scandir

    class SlowEntries:
        def __enter__(self) -> tuple[()]:
            time.sleep(0.12)
            return ()

        def __exit__(self, *args: object) -> None:
            del args

    def slow_scandir(path: str) -> SlowEntries:
        assert path == "/proc"
        return SlowEntries()

    monkeypatch.setattr(group_module.os, "scandir", slow_scandir)
    monkeypatch.setattr(
        group_module,
        "NAMESPACE_SCAN_COMMAND",
        (sys.executable, "-I", "-c", "import time; time.sleep(0.12)"),
        raising=False,
    )
    ticks: list[float] = []
    loop = asyncio.get_running_loop()

    async def heartbeat() -> None:
        while True:
            ticks.append(loop.time())
            await asyncio.sleep(0.001)

    beat = asyncio.create_task(heartbeat())
    try:
        assert await group_module._wait_execution_namespace_gone(12345, 0.3)
    finally:
        beat.cancel()
        with pytest.raises(asyncio.CancelledError):
            await beat
        monkeypatch.setattr(group_module.os, "scandir", original_scandir)

    gaps = [right - left for left, right in zip(ticks, ticks[1:], strict=False)]
    assert len(ticks) >= _MIN_SCAN_HEARTBEATS
    assert max(gaps) < _MAX_SCAN_GAP_SECONDS


@pytest.mark.asyncio
async def test_namespace_scan_timeout_kills_and_reaps_the_isolated_process(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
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
    started = asyncio.get_running_loop().time()
    assert not await group_module._wait_execution_namespace_gone(123, _SCAN_TIMEOUT_SECONDS)
    assert asyncio.get_running_loop().time() - started < _MAX_SCAN_TIMEOUT_ELAPSED
    pid = await _wait_for_file(marker)
    assert not _pid_exists(pid)


@pytest.mark.asyncio
async def test_namespace_scan_cancellation_propagates_and_reaps_the_isolated_process(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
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
    scan = asyncio.create_task(group_module._wait_execution_namespace_gone(123, 5))
    pid = await _wait_for_file(marker)
    assert _pid_exists(pid)
    scan.cancel()
    with pytest.raises(asyncio.CancelledError):
        await scan
    assert not _pid_exists(pid)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("returncode", "expected"),
    [
        (SCAN_GONE, True),
        (SCAN_STILL_PRESENT, False),
    ],
)
async def test_namespace_scan_maps_gone_and_present_exit_codes(
    returncode: int,
    expected: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        group_module,
        "NAMESPACE_SCAN_COMMAND",
        (sys.executable, "-I", "-c", f"raise SystemExit({returncode})"),
    )
    assert await group_module._wait_execution_namespace_gone(123, 1) is expected


@pytest.mark.asyncio
@pytest.mark.parametrize("returncode", [SCAN_ERROR, 70])
async def test_namespace_scan_maps_failures_to_cleanup_errors(
    returncode: int,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        group_module,
        "NAMESPACE_SCAN_COMMAND",
        (sys.executable, "-I", "-c", f"raise SystemExit({returncode})"),
    )
    with pytest.raises(ProcessGroupCleanupError):
        await group_module._wait_execution_namespace_gone(123, 1)


@pytest.mark.asyncio
async def test_namespace_scan_zero_deadline_does_not_spawn(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = 0

    async def spawn(*args: object, **kwargs: object) -> object:
        nonlocal calls
        del args, kwargs
        calls += 1
        return object()

    monkeypatch.setattr(group_module.asyncio, "create_subprocess_exec", spawn)
    assert not await group_module._wait_execution_namespace_gone(123, 0)
    assert calls == 0


@pytest.mark.asyncio
async def test_namespace_scan_start_failure_is_a_cleanup_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        group_module,
        "NAMESPACE_SCAN_COMMAND",
        ("/definitely/missing/renderer-scanner",),
    )
    with pytest.raises(ProcessGroupCleanupError, match="could not be started"):
        await group_module._wait_execution_namespace_gone(123, 0.1)


@pytest.mark.asyncio
async def test_namespace_scanner_reap_timeout_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class StuckProcess:
        returncode = None

        def kill(self) -> None:
            pass

        async def wait(self) -> int:
            await asyncio.Event().wait()
            return 0

    monkeypatch.setattr(group_module, "NAMESPACE_SCAN_STOP_SECONDS", 0.01)
    with pytest.raises(ProcessGroupCleanupError, match="could not be reaped"):
        await group_module._stop_namespace_scanner(cast(asyncio.subprocess.Process, StuckProcess()))


@pytest.mark.asyncio
async def test_cancelled_close_waits_on_the_single_shutdown_owner() -> None:
    renderer = L1Renderer()
    job = _job()
    renderer._active_job = job
    renderer._active_process = cast(asyncio.subprocess.Process, object())
    cleanup_started = asyncio.Event()
    kill_release = asyncio.Event()
    reap_release = asyncio.Event()
    cleanup_finished = asyncio.Event()

    async def consumer_cleanup() -> None:
        cleanup_started.set()
        await kill_release.wait()
        await reap_release.wait()
        renderer._active_process = None
        renderer._active_job = None
        cleanup_finished.set()

    renderer._consumer_task = asyncio.create_task(consumer_cleanup())
    first_close = asyncio.create_task(renderer.close())
    await cleanup_started.wait()
    first_close.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first_close

    consumer = renderer._consumer_task
    assert consumer is not None
    assert not consumer.cancelled()
    assert not cleanup_finished.is_set()
    assert renderer._active_job is job
    assert renderer._active_process is not None
    with pytest.raises(RendererError) as rejected:
        await job.future
    assert rejected.value.code is ErrorCode.UNAVAILABLE

    second_close = asyncio.create_task(renderer.close())
    await asyncio.sleep(0)
    assert not second_close.done()
    kill_release.set()
    await asyncio.sleep(0)
    assert not second_close.done()
    assert not consumer.cancelled()
    assert renderer._active_process is not None
    if hasattr(renderer, "_shutdown_task"):
        shutdown = renderer._shutdown_task
        assert shutdown is not None
        assert not shutdown.done()

    reap_release.set()
    await asyncio.wait_for(second_close, timeout=1)
    await renderer.close()

    assert cleanup_finished.is_set()
    assert renderer._active_job is None
    assert renderer._active_process is None
    assert renderer._consumer_task is None
    assert getattr(renderer, "_shutdown_task", None) is None


@pytest.mark.asyncio
async def test_namespace_scanner_stop_accepts_an_already_exited_process() -> None:
    class ExitedProcess:
        returncode = 0
        waits = 0

        def kill(self) -> None:
            raise AssertionError("exited scanner must not be killed again")

        async def wait(self) -> int:
            self.waits += 1
            return 0

    process = ExitedProcess()
    await group_module._stop_namespace_scanner(cast(asyncio.subprocess.Process, process))
    assert process.waits == 1


@pytest.mark.asyncio
async def test_cleanup_error_without_active_references_finishes_shutdown() -> None:
    renderer = L1Renderer()

    async def failed_consumer() -> None:
        raise RuntimeError("cleanup failed after releasing resources")

    consumer = asyncio.create_task(failed_consumer())
    renderer._consumer_task = consumer
    await renderer._join_consumer(consumer)
    assert renderer._consumer_task is None
    assert renderer._active_process is None
    assert renderer._active_job is None


@pytest.mark.asyncio
async def test_cleanup_error_with_active_reference_preserves_owner() -> None:
    renderer = L1Renderer()
    renderer._active_process = cast(asyncio.subprocess.Process, object())

    async def failed_consumer() -> None:
        raise RuntimeError("cleanup failed before reaping")

    consumer = asyncio.create_task(failed_consumer())
    renderer._consumer_task = consumer
    with pytest.raises(RuntimeError, match="before reaping"):
        await renderer._join_consumer(consumer)
    assert renderer._consumer_task is consumer
    assert renderer._active_process is not None


@pytest.mark.asyncio
async def test_consumer_exit_with_active_reference_is_not_success() -> None:
    renderer = L1Renderer()
    renderer._active_process = cast(asyncio.subprocess.Process, object())
    consumer = asyncio.create_task(asyncio.sleep(0))
    renderer._consumer_task = consumer
    with pytest.raises(RuntimeError, match="active execution state"):
        await renderer._join_consumer(consumer)
    assert renderer._consumer_task is consumer
    assert renderer._active_process is not None


@pytest.mark.asyncio
async def test_shutdown_join_ignores_a_replaced_consumer_reference() -> None:
    renderer = L1Renderer()
    consumer = asyncio.create_task(asyncio.sleep(0))
    await renderer._join_consumer(consumer)
    assert renderer._consumer_task is None


@pytest.mark.asyncio
async def test_cancelled_shutdown_task_does_not_cancel_consumer_and_can_restart() -> None:
    renderer = L1Renderer()
    job = _job()
    renderer._active_job = job
    renderer._active_process = cast(asyncio.subprocess.Process, object())
    release = asyncio.Event()

    async def consumer() -> None:
        await release.wait()
        renderer._active_process = None
        renderer._active_job = None

    renderer._consumer_task = asyncio.create_task(consumer())
    first_shutdown = asyncio.create_task(renderer._join_consumer(renderer._consumer_task))
    renderer._shutdown_task = first_shutdown
    await asyncio.sleep(0)
    first_shutdown.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first_shutdown
    assert renderer._consumer_task is not None
    assert not renderer._consumer_task.cancelled()
    release.set()
    await renderer.close()
    with pytest.raises(RendererError) as rejected:
        await job.future
    assert rejected.value.code is ErrorCode.UNAVAILABLE
    assert renderer._consumer_task is None
    assert renderer._active_process is None
    assert renderer._shutdown_task is None


@pytest.mark.asyncio
@pytest.mark.skipif(
    not sys.platform.startswith("linux") or github_actions_without_real_reaper(),
    reason="real /proc namespace pressure requires Linux with a verified reaper",
)
async def test_real_namespace_scan_keeps_renderer_health_timer_and_close_responsive() -> None:
    helper_processes = [
        await asyncio.create_subprocess_exec(
            "sleep",
            "2",
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        for _ in range(128)
    ]
    loop = asyncio.get_running_loop()
    ticks: list[float] = []
    stop_heartbeat = asyncio.Event()
    timer_fired = asyncio.Event()

    async def heartbeat() -> None:
        while not stop_heartbeat.is_set():
            ticks.append(loop.time())
            await asyncio.sleep(0.001)

    beat = asyncio.create_task(heartbeat())
    renderer = L1Renderer()
    timer = loop.call_later(0.02, timer_fired.set)
    try:
        inode = os.stat("/proc/self/ns/pid").st_ino
        scan = asyncio.create_task(group_module._wait_execution_namespace_gone(inode, 0.25))
        parsed = await asyncio.wait_for(renderer.parse_yaml("value: responsive\n"), timeout=3)
        assert health() == {"status": "ok"}
        await asyncio.wait_for(renderer.close(), timeout=2)
        scan_result = await asyncio.wait_for(scan, timeout=1)
    finally:
        timer.cancel()
        stop_heartbeat.set()
        await beat
        for process in helper_processes:
            process.kill()
        await asyncio.gather(*(process.wait() for process in helper_processes))

    gaps = [right - left for left, right in zip(ticks, ticks[1:], strict=False)]
    assert parsed == {"value": "responsive"}
    assert timer_fired.is_set()
    assert scan_result is False
    assert len(ticks) >= _MIN_SCAN_HEARTBEATS
    assert max(gaps) < _MAX_SCAN_GAP_SECONDS


@pytest.mark.asyncio
async def test_wait_process_group_delegates_namespace_membership_to_persistent_scanner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[int, float]] = []

    class Scanner:
        async def wait_gone(self, inode: int, timeout_seconds: float) -> bool:
            calls.append((inode, timeout_seconds))
            return True

    async def presence_closed(fd: int, timeout_seconds: float) -> bool:
        del fd, timeout_seconds
        return True

    owner = group_module.ProcessGroupSentinel(
        sentinel_pid=123,
        presence_fd=-1,
        pidfd=1,
        execution_namespace_inode=456,
    )
    monkeypatch.setattr(group_module.sys, "platform", "linux")
    monkeypatch.setattr(group_module, "_wait_presence_closed", presence_closed)
    assert await _REAL_WAIT_PROCESS_GROUP_GONE(
        owner,
        timeout_seconds=1,
        namespace_scanner=cast(NamespaceScanner, Scanner()),
    )
    assert calls == [(456, calls[0][1])]
    assert 0 < calls[0][1] <= 1


@pytest.mark.asyncio
async def test_failed_shutdown_owner_is_retried_without_clearing_references() -> None:
    class FailingOnceScanner:
        def __init__(self) -> None:
            self.calls = 0

        async def close(self) -> None:
            self.calls += 1
            if self.calls == 1:
                raise namespace_scan.ProcessGroupCleanupError("scanner reap pending")

    scanner = FailingOnceScanner()
    renderer = L1Renderer()
    renderer._namespace_scanner = cast(namespace_scan.NamespaceScanner, scanner)
    consumer = asyncio.create_task(asyncio.sleep(0))
    renderer._consumer_task = consumer

    await renderer.close()
    first_shutdown = renderer._shutdown_task
    assert first_shutdown is not None and first_shutdown.done()
    assert renderer._consumer_task is consumer

    await renderer.close()
    assert scanner.calls == _SCANNER_CLOSE_CALLS
    assert renderer._consumer_task is None
    assert renderer._shutdown_task is None
