from __future__ import annotations

import asyncio
import os
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import cast

import pytest
from integration.l1_renderer.ci_adapter import github_actions_without_real_reaper

from ars.api.health import health
from ars.plugin_runtime.l1.renderer import L1Renderer, RendererError, namespace_scan
from ars.plugin_runtime.l1.renderer import execution as execution_module
from ars.plugin_runtime.l1.renderer import process_group as group_module
from ars.plugin_runtime.l1.renderer import supervisor as supervisor_module
from ars.plugin_runtime.l1.renderer.errors import ErrorCode
from ars.plugin_runtime.l1.renderer.execution import ExecutionCleanup
from ars.plugin_runtime.l1.renderer.namespace_scan import (
    SCAN_ERROR,
    SCAN_GONE,
    SCAN_STILL_PRESENT,
    NamespaceScanner,
)
from ars.plugin_runtime.l1.renderer.process_group import (
    ProcessGroupCleanupError,
    ProcessGroupSentinel,
)
from ars.plugin_runtime.l1.renderer.queue_state import Job as _Job
from ars.plugin_runtime.l1.renderer.queue_state import discard_queued
from ars.plugin_runtime.l1.renderer.request import RendererRequest

_REAL_WAIT_PROCESS_GROUP_GONE = group_module.wait_process_group_gone

_MIN_SCAN_HEARTBEATS = 20
_RETRY_CALL_COUNT = 2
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


async def _start_present_scanner(
    scanner: NamespaceScanner,
) -> tuple[asyncio.subprocess.Process, int]:
    namespace_inode = os.stat("/proc/self/ns/pid").st_ino
    assert not await scanner.wait_gone(namespace_inode, 0.5)
    process = scanner._process
    assert process is not None
    return process, namespace_inode


async def _wait_until_scanner_reaped(
    scanner: NamespaceScanner,
    pid: int,
    process: asyncio.subprocess.Process,
) -> None:
    for _ in range(100):
        if scanner._process is None and not _pid_exists(pid):
            assert process.returncode is not None
            return
        await asyncio.sleep(0.01)
    raise AssertionError("idle scanner was not reaped")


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


def _slow_scanner_command(marker: Path, release: Path) -> tuple[str, ...]:
    script = (
        "import os,sys,time\n"
        "from pathlib import Path\n"
        f"Path({str(marker)!r}).write_text(str(os.getpid()))\n"
        "for _ in sys.stdin.buffer:\n"
        f" while not Path({str(release)!r}).exists(): time.sleep(0.01)\n"
        " sys.stdout.buffer.write(b'gone\\n')\n"
        " sys.stdout.buffer.flush()\n"
    )
    return sys.executable, "-I", "-c", script


async def _assert_renderer_progress_during_slow_scan(
    renderer: L1Renderer,
    concurrent: L1Renderer,
    scan_call: asyncio.Task[object],
    paths: tuple[Path, Path],
    timer_fired: asyncio.Event,
) -> tuple[int, object, ErrorCode, bool]:
    marker, release = paths
    scanner_pid = await _wait_for_file(marker)
    assert _pid_exists(scanner_pid)
    assert not scan_call.done()
    assert health() == {"status": "ok"}
    concurrent_result = await asyncio.wait_for(
        concurrent.parse_yaml("value: concurrent\n"),
        timeout=3,
    )
    await asyncio.wait_for(concurrent.close(), timeout=2)
    assert not scan_call.done()
    assert _pid_exists(scanner_pid)
    close = asyncio.create_task(renderer.close())
    await asyncio.sleep(0.03)
    assert not close.done()
    release.write_text("release", encoding="ascii")
    await asyncio.wait_for(close, timeout=3)
    with pytest.raises(RendererError) as rejected:
        await scan_call
    return (
        scanner_pid,
        concurrent_result,
        rejected.value.code,
        timer_fired.is_set(),
    )


@pytest.mark.asyncio
@pytest.mark.skipif(
    not sys.platform.startswith("linux") or github_actions_without_real_reaper(),
    reason="real /proc namespace pressure requires Linux with a verified reaper",
)
async def test_real_linux_slow_scanner_keeps_renderer_health_timer_render_and_close_responsive(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    record_property: Callable[[str, object], None],
) -> None:
    marker = tmp_path / "slow-scanner.pid"
    release = tmp_path / "slow-scanner.release"
    renderer = L1Renderer()
    renderer._namespace_scanner = NamespaceScanner(_slow_scanner_command(marker, release))
    concurrent = L1Renderer()
    original_scandir = group_module.os.scandir

    def old_sync_scan_probe(path: str) -> object:
        # A pre-fix synchronous scan blocks the event loop here. The scanner
        # child never calls this parent-process function.
        if path == "/proc":
            time.sleep(0.12)
        return original_scandir(path)

    monkeypatch.setattr(group_module.os, "scandir", old_sync_scan_probe)
    loop = asyncio.get_running_loop()
    ticks: list[float] = []
    stop_heartbeat = asyncio.Event()
    timer_fired = asyncio.Event()

    async def heartbeat() -> None:
        while not stop_heartbeat.is_set():
            ticks.append(loop.time())
            await asyncio.sleep(0.001)

    beat = asyncio.create_task(heartbeat())
    timer = loop.call_later(0.02, timer_fired.set)
    scan_call = asyncio.create_task(renderer.parse_yaml("value: responsive\n"))
    try:
        (
            scanner_pid,
            concurrent_result,
            error_code,
            timer_was_observed,
        ) = await _assert_renderer_progress_during_slow_scan(
            renderer,
            concurrent,
            scan_call,
            (marker, release),
            timer_fired,
        )
    finally:
        timer.cancel()
        stop_heartbeat.set()
        await beat
        if not concurrent._closed:
            await asyncio.wait_for(concurrent.close(), timeout=2)
        await asyncio.wait_for(renderer.close(), timeout=4)

    gaps = [right - left for left, right in zip(ticks, ticks[1:], strict=False)]
    max_gap = max(gaps)
    record_property("scanner_heartbeat_ticks", len(ticks))
    record_property("scanner_max_event_loop_gap_seconds", max_gap)
    assert error_code is ErrorCode.UNAVAILABLE
    assert concurrent_result == {"value": "concurrent"}
    assert timer_was_observed
    assert len(ticks) >= _MIN_SCAN_HEARTBEATS
    assert max_gap < _MAX_SCAN_GAP_SECONDS
    assert not _pid_exists(scanner_pid)
    assert renderer._active_job is None
    assert renderer._active_process is None
    assert renderer._consumer_task is None
    assert renderer._shutdown_task is None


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


class _CleanupProcess:
    def __init__(self) -> None:
        self.pid = 4242
        self.returncode: int | None = None
        self.kills = 0
        self.waits = 0

    def kill(self) -> None:
        self.kills += 1
        self.returncode = -9

    async def wait(self) -> int:
        self.waits += 1
        self.returncode = 0
        return 0


class _IdleScanner:
    def __init__(self) -> None:
        self.close_calls = 0

    async def close(self) -> None:
        self.close_calls += 1


@pytest.mark.asyncio
async def test_cleanup_without_owner_reaps_direct_process_and_can_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    process = _CleanupProcess()
    scanner = _IdleScanner()
    status_read, status_write = os.pipe()
    cleanup_state = ExecutionCleanup(
        process=cast(asyncio.subprocess.Process, process),
        status_read=status_read,
    )
    real_wait_reaped = execution_module.wait_process_reaped
    calls = 0

    async def fail_once(
        selected: asyncio.subprocess.Process,
        timeout_seconds: float = 1.0,
    ) -> None:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise ProcessGroupCleanupError("direct child reap pending")
        await real_wait_reaped(selected, timeout_seconds)

    monkeypatch.setattr(execution_module, "wait_process_reaped", fail_once)

    with pytest.raises(ProcessGroupCleanupError, match="direct child"):
        await cleanup_state.run(cast(NamespaceScanner, scanner), close_scanner=False)
    assert not cleanup_state.resources_cleaned
    os.fstat(status_read)

    await cleanup_state.run(cast(NamespaceScanner, scanner), close_scanner=True)

    assert calls == _RETRY_CALL_COUNT
    assert cleanup_state.resources_cleaned
    assert process.returncode is not None
    assert scanner.close_calls == 1
    with pytest.raises(OSError):
        os.fstat(status_read)
    os.close(status_write)


class _CleanupFailureHarness:
    def __init__(self, failure_stage: str, *, require_abort: bool = True) -> None:
        self.failure_stage = failure_stage
        self.require_abort = require_abort
        self.renderer = L1Renderer()
        self.job = _job()
        self.process = _CleanupProcess()
        presence_read, self.presence_write = os.pipe()
        self.owner = ProcessGroupSentinel(self.process.pid, presence_read, None)
        self.status_read, self.status_write = os.pipe()
        self.spawned = asyncio.Event()
        self.kill_calls = 0
        self.reap_calls = 0
        self.group_calls = 0
        self.spawn_calls = 0
        self.real_wait_reaped = group_module.wait_process_reaped
        self.scanner = _IdleScanner()
        self.renderer._namespace_scanner = cast(NamespaceScanner, self.scanner)

    async def verify_available(self, deadline: float | None = None) -> None:
        del deadline

    async def spawn(
        self, *args: object, **kwargs: object
    ) -> tuple[object, ProcessGroupSentinel, int]:
        del args, kwargs
        self.spawn_calls += 1
        self.spawned.set()
        return self.process, self.owner, self.status_read

    async def pending_exchange(self, *args: object, **kwargs: object) -> object:
        del args, kwargs
        await asyncio.Event().wait()
        raise AssertionError("unreachable")

    async def close_exchange(self, *args: object, **kwargs: object) -> object:
        del args, kwargs
        if self.require_abort:
            await self.job.abort.wait()
            raise RendererError(ErrorCode.UNAVAILABLE)
        raise RendererError(ErrorCode.TIMEOUT)

    def flaky_kill(self, selected: ProcessGroupSentinel) -> None:
        assert selected is self.owner
        self.kill_calls += 1
        selected.signal_sent = True
        if self.failure_stage == "kill" and self.kill_calls == 1:
            raise ProcessGroupCleanupError("kill phase failed")

    async def flaky_wait_reaped(
        self,
        selected: asyncio.subprocess.Process,
        timeout_seconds: float,
    ) -> None:
        self.reap_calls += 1
        if self.failure_stage == "reap" and self.reap_calls == 1:
            raise ProcessGroupCleanupError("reap phase failed")
        await self.real_wait_reaped(selected, timeout_seconds)

    async def flaky_group_gone(
        self,
        selected: ProcessGroupSentinel,
        *,
        timeout_seconds: float = group_module.GROUP_WAIT_SECONDS,
        namespace_scanner: NamespaceScanner | None = None,
    ) -> bool:
        del timeout_seconds, namespace_scanner
        assert selected is self.owner
        self.group_calls += 1
        if self.failure_stage == "scanner" and self.group_calls == 1:
            raise ProcessGroupCleanupError("scanner phase failed")
        return not (self.failure_stage == "kill" and self.group_calls == 1)

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(self.renderer, "_verify_available", self.verify_available)
        monkeypatch.setattr(supervisor_module, "spawn_owned_worker", self.spawn)
        monkeypatch.setattr(supervisor_module, "exchange_worker", self.pending_exchange)
        monkeypatch.setattr(supervisor_module, "await_exchange_outcome", self.close_exchange)
        monkeypatch.setattr(group_module, "kill_owned_process_group", self.flaky_kill)
        monkeypatch.setattr(group_module, "wait_process_reaped", self.flaky_wait_reaped)
        monkeypatch.setattr(group_module, "wait_process_group_gone", self.flaky_group_gone)

    async def await_spawn(self) -> None:
        self.renderer._queue.put_nowait(self.job)
        self.renderer._ensure_consumer()
        await asyncio.wait_for(self.spawned.wait(), timeout=1)

    async def assert_first_failure(self) -> None:
        with pytest.raises(RendererError) as rejected:
            await self.job.future
        assert rejected.value.code is ErrorCode.UNAVAILABLE
        assert self.renderer._active_job is self.job
        assert self.renderer._active_process is self.process
        assert self.renderer._consumer_task is not None
        assert not self.owner.closed
        os.fstat(self.status_read)
        assert (self.kill_calls, self.reap_calls) == (1, 1)
        assert self.group_calls == (0 if self.failure_stage == "reap" else 1)

    async def assert_retry_success(self) -> None:
        await asyncio.wait_for(self.renderer.close(), timeout=1)
        assert self.renderer._active_job is None
        assert self.renderer._active_process is None
        assert self.renderer._consumer_task is None
        assert self.renderer._shutdown_task is None
        assert self.owner.closed
        with pytest.raises(OSError):
            os.fstat(self.status_read)
        assert self.scanner.close_calls >= 1

    def close_fds(self) -> None:
        os.close(self.presence_write)
        os.close(self.status_write)


@pytest.mark.asyncio
@pytest.mark.parametrize("failure_stage", ["kill", "reap", "scanner"])
async def test_cleanup_failure_preserves_retry_owner_until_next_close(
    failure_stage: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    harness = _CleanupFailureHarness(failure_stage)
    harness.install(monkeypatch)
    await harness.await_spawn()
    await asyncio.wait_for(harness.renderer.close(), timeout=1)
    await harness.assert_first_failure()
    await harness.assert_retry_success()
    harness.close_fds()


@pytest.mark.asyncio
async def test_non_close_cleanup_failure_fails_renderer_closed_and_retries_same_owner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    harness = _CleanupFailureHarness("kill", require_abort=False)
    harness.install(monkeypatch)
    queued_job = _job()
    harness.renderer._queue.put_nowait(harness.job)
    harness.renderer._queue.put_nowait(queued_job)
    harness.renderer._ensure_consumer()
    consumer = harness.renderer._consumer_task
    assert consumer is not None
    await asyncio.wait_for(harness.spawned.wait(), timeout=1)

    with pytest.raises(ProcessGroupCleanupError, match="survived a failed cleanup"):
        await asyncio.wait_for(consumer, timeout=1)
    with pytest.raises(RendererError) as active_error:
        await harness.job.future
    assert active_error.value.code is ErrorCode.WORKER_CRASHED
    with pytest.raises(RendererError) as queued_error:
        await asyncio.wait_for(queued_job.future, timeout=0.2)
    assert queued_error.value.code is ErrorCode.UNAVAILABLE
    await asyncio.wait_for(harness.renderer._queue.join(), timeout=1)

    assert harness.renderer._closed
    assert harness.renderer._consumer_task is consumer
    assert harness.renderer._active_job is harness.job
    assert harness.renderer._active_process is harness.process
    assert not harness.owner.closed
    os.fstat(harness.status_read)
    with pytest.raises(RendererError) as rejected:
        await harness.renderer.parse_yaml("value: must-not-run\n")
    assert rejected.value.code is ErrorCode.UNAVAILABLE
    assert harness.spawn_calls == 1
    assert harness.renderer._consumer_task is consumer

    await harness.assert_retry_success()
    harness.close_fds()


@pytest.mark.asyncio
@pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="real scanner lifecycle is Linux-only"
)
async def test_consumer_reaps_idle_scanner_after_queued_job_disappears(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(namespace_scan, "SCAN_RESPONSE_RESERVE_SECONDS", 0.2)
    renderer = L1Renderer()
    scanner = renderer._namespace_scanner
    baseline_fds = len(os.listdir("/proc/self/fd"))
    baseline_tasks = set(asyncio.all_tasks())
    first_process, namespace_inode = await _start_present_scanner(scanner)
    first_pid = first_process.pid
    renderer_started = asyncio.Event()
    release_cleanup = asyncio.Event()
    rebuilt = asyncio.Event()
    execute_calls = 0

    async def execute(job: _Job) -> object:
        nonlocal execute_calls
        del job
        execute_calls += 1
        if execute_calls == 1:
            renderer_started.set()
            await release_cleanup.wait()
        else:
            await scanner.wait_gone(namespace_inode, 0.5)
            rebuilt.set()
        return {"value": "ok"}

    monkeypatch.setattr(renderer, "_execute", execute)
    active = _job()
    queued = _job()
    renderer._queue.put_nowait(active)
    renderer._queue.put_nowait(queued)
    renderer._ensure_consumer()
    await asyncio.wait_for(renderer_started.wait(), timeout=1)

    queued.abort.set()
    discard_queued(renderer._queue, queued)
    release_cleanup.set()
    assert await asyncio.wait_for(active.future, timeout=1) == {"value": "ok"}
    with pytest.raises(RendererError) as rejected:
        await queued.future
    assert rejected.value.code is ErrorCode.UNAVAILABLE

    await _wait_until_scanner_reaped(scanner, first_pid, first_process)

    following = _job()
    renderer._queue.put_nowait(following)
    assert await asyncio.wait_for(following.future, timeout=1) == {"value": "ok"}
    assert rebuilt.is_set()
    second_process = scanner._process
    assert second_process is not None
    assert second_process.pid != first_pid

    await _wait_until_scanner_reaped(scanner, second_process.pid, second_process)

    await asyncio.wait_for(renderer.close(), timeout=1)
    assert len(os.listdir("/proc/self/fd")) == baseline_fds
    assert asyncio.all_tasks() == baseline_tasks


@pytest.mark.asyncio
async def test_close_stops_an_explicitly_idle_consumer() -> None:
    renderer = L1Renderer()
    renderer._ensure_consumer()
    await asyncio.sleep(0)
    consumer = renderer._consumer_task
    assert consumer is not None
    assert not consumer.done()

    await asyncio.wait_for(renderer.close(), timeout=1)

    assert consumer.cancelled()
    assert renderer._consumer_task is None
    assert renderer._shutdown_task is None
    assert renderer._active_job is None
    assert renderer._active_process is None


@pytest.mark.asyncio
async def test_consumer_breaks_when_close_races_idle_scanner_shutdown() -> None:
    renderer = L1Renderer()

    class ClosingScanner:
        async def close(self) -> None:
            renderer._closed = True

    renderer._namespace_scanner = cast(NamespaceScanner, ClosingScanner())
    renderer._ensure_consumer()
    consumer = renderer._consumer_task
    assert consumer is not None
    await asyncio.wait_for(consumer, timeout=1)

    await renderer.close()
    assert renderer._consumer_task is None
    assert renderer._shutdown_task is None


@pytest.mark.asyncio
async def test_retry_pending_cleanup_without_state_still_finalizes() -> None:
    renderer = L1Renderer()
    consumer = asyncio.create_task(asyncio.sleep(0))
    renderer._consumer_task = consumer
    await consumer

    await renderer._retry_pending_cleanup(consumer)

    assert renderer._consumer_task is None
    assert renderer._active_job is None
    assert renderer._active_process is None
    assert renderer._shutdown_task is None


@pytest.mark.asyncio
async def test_join_consumer_preserves_pending_cleanup_state() -> None:
    renderer = L1Renderer()
    cleanup_state = ExecutionCleanup()
    renderer._cleanup_state = cleanup_state

    async def failed_consumer() -> None:
        raise RuntimeError("cleanup state remains retryable")

    consumer = asyncio.create_task(failed_consumer())
    renderer._consumer_task = consumer
    with pytest.raises(RuntimeError, match="retryable"):
        await renderer._join_consumer(consumer)

    assert renderer._consumer_task is consumer
    assert renderer._cleanup_state is cleanup_state
    renderer._cleanup_state = None


@pytest.mark.asyncio
async def test_cleanup_released_resources_retries_idle_scanner_owner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    renderer = L1Renderer()
    process = _CleanupProcess()
    status_read, status_write = os.pipe()
    cleanup_state = ExecutionCleanup(
        process=cast(asyncio.subprocess.Process, process),
        status_read=status_read,
        resources_cleaned=True,
    )
    renderer._active_process = cast(asyncio.subprocess.Process, process)
    renderer._cleanup_state = cleanup_state

    class FailingOnceScanner:
        def __init__(self) -> None:
            self.calls = 0

        async def close(self) -> None:
            self.calls += 1
            if self.calls == 1:
                raise namespace_scan.ProcessGroupCleanupError("scanner close retry")

    scanner = FailingOnceScanner()
    renderer._namespace_scanner = cast(NamespaceScanner, scanner)

    with pytest.raises(namespace_scan.ProcessGroupCleanupError, match="retry"):
        await renderer._cleanup_execution(cleanup_state)
    assert renderer._cleanup_state is cleanup_state
    assert renderer._active_process is not None
    os.fstat(status_read)

    await renderer._cleanup_execution(cleanup_state)
    assert renderer._cleanup_state is None
    assert renderer._active_process is None
    with pytest.raises(OSError):
        os.fstat(status_read)
    os.close(status_write)


@pytest.mark.asyncio
async def test_cleanup_retains_nonmatching_owner_references() -> None:
    renderer = L1Renderer()
    status_read, status_write = os.pipe()
    other_process = cast(asyncio.subprocess.Process, object())
    other_cleanup = ExecutionCleanup()
    cleanup_state = ExecutionCleanup(
        process=cast(asyncio.subprocess.Process, _CleanupProcess()),
        status_read=status_read,
        resources_cleaned=True,
    )
    renderer._active_process = other_process
    renderer._cleanup_state = other_cleanup

    await renderer._cleanup_execution(cleanup_state)

    assert renderer._active_process is other_process
    assert renderer._cleanup_state is other_cleanup
    with pytest.raises(OSError):
        os.fstat(status_read)
    renderer._active_process = None
    renderer._cleanup_state = None
    os.close(status_write)


@pytest.mark.asyncio
async def test_run_admitted_job_reraises_renderer_error_with_pending_cleanup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    renderer = L1Renderer()
    cleanup_state = ExecutionCleanup()

    async def failed_execute(job: _Job) -> object:
        del job
        renderer._cleanup_state = cleanup_state
        raise RendererError(ErrorCode.TIMEOUT)

    monkeypatch.setattr(renderer, "_execute", failed_execute)
    job = _job()
    with pytest.raises(RendererError) as cleanup_error:
        await renderer._run_admitted_job(job)
    assert cleanup_error.value.code is ErrorCode.TIMEOUT
    with pytest.raises(RendererError) as public_error:
        await job.future
    assert public_error.value.code is ErrorCode.TIMEOUT
    assert renderer._active_job is job
    assert renderer._cleanup_state is cleanup_state

    renderer._active_job = None
    renderer._cleanup_state = None
