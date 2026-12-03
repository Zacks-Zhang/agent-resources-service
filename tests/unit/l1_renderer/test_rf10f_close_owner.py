from __future__ import annotations

import asyncio
import signal
import sys
from types import SimpleNamespace
from typing import Any, cast

import pytest
from integration.l1_renderer.ci_adapter import github_actions_without_real_reaper

from ars.plugin_runtime.l1.renderer import ErrorCode, L1Renderer, RendererError
from ars.plugin_runtime.l1.renderer import process_group as group_module
from ars.plugin_runtime.l1.renderer.process_group import ProcessGroupCleanupError
from ars.plugin_runtime.l1.renderer.request import RendererRequest
from ars.plugin_runtime.l1.renderer.supervisor import _Job

_ANCHOR_SIGNAL_COUNT = 2


@pytest.mark.asyncio
async def test_rf10f_close_waits_for_consumer_without_touching_reused_pgid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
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
    kill_calls: list[tuple[int, int]] = []

    async def consumer_owns_cleanup() -> None:
        started.set()
        await release.wait()
        renderer._active_process = None
        renderer._active_job = None

    def unexpected_stale_kill(pgid: int, sig: int) -> None:
        kill_calls.append((pgid, sig))
        raise AssertionError("close touched a PGID after consumer cleanup")

    renderer._consumer_task = asyncio.create_task(consumer_owns_cleanup())
    monkeypatch.setattr(group_module.os, "killpg", unexpected_stale_kill)
    first_close = asyncio.create_task(renderer.close())
    second_close = asyncio.create_task(renderer.close())
    await started.wait()
    release.set()
    await asyncio.gather(first_close, second_close)

    with pytest.raises(RendererError) as rejected:
        await job.future
    assert rejected.value.code is ErrorCode.UNAVAILABLE
    assert renderer._active_process is None
    assert kill_calls == []


@pytest.mark.asyncio
async def test_rf10f_active_close_has_one_kill_owner_and_no_internal_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    worker = "import sys,time; sys.stdin.buffer.readline(); time.sleep(30)"
    renderer = L1Renderer(_worker_command=(sys.executable, "-c", worker))
    call = asyncio.create_task(renderer.parse_yaml("value: ok\n"))
    for _ in range(200):
        process = renderer._active_process
        if process is not None:
            break
        await asyncio.sleep(0.01)
    else:
        raise AssertionError("worker did not become active")

    worker_pid = process.pid
    kill_calls: list[tuple[int, int]] = []
    pidfd_calls: list[tuple[int, int]] = []
    original_killpg = group_module.os.killpg

    def recording_killpg(pgid: int, sig: int) -> None:
        if sig == signal.SIGKILL:
            kill_calls.append((pgid, sig))
        original_killpg(pgid, sig)

    monkeypatch.setattr(group_module.os, "killpg", recording_killpg)
    original_pidfd_signal = group_module._send_pidfd_signal

    def recording_pidfd_signal(pidfd: int) -> None:
        pidfd_calls.append((pidfd, signal.SIGKILL))
        original_pidfd_signal(pidfd)

    monkeypatch.setattr(
        group_module,
        "_send_pidfd_signal",
        recording_pidfd_signal,
    )
    await renderer.close()
    with pytest.raises(RendererError) as rejected:
        await call
    await renderer.close()

    assert rejected.value.code is ErrorCode.UNAVAILABLE
    assert renderer._active_process is None
    if sys.platform.startswith("linux") and not github_actions_without_real_reaper():
        assert kill_calls == []
        assert len(pidfd_calls) == _ANCHOR_SIGNAL_COUNT
        assert all(signum == signal.SIGKILL for _, signum in pidfd_calls)
    else:
        assert kill_calls == [(worker_pid, signal.SIGKILL)]
        assert pidfd_calls == []
    if not github_actions_without_real_reaper():
        with pytest.raises(ProcessLookupError):
            original_killpg(worker_pid, 0)


@pytest.mark.asyncio
async def test_rf10f_continuously_reused_group_is_never_touched_by_close(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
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
    stale_calls: list[tuple[int, int]] = []

    async def consumer_owns_cleanup() -> None:
        started.set()
        await release.wait()
        renderer._active_process = None
        renderer._active_job = None

    def stale_kill(pgid: int, sig: int) -> None:
        stale_calls.append((pgid, sig))

    renderer._consumer_task = asyncio.create_task(consumer_owns_cleanup())
    monkeypatch.setattr(group_module.os, "killpg", stale_kill)
    first_close = asyncio.create_task(renderer.close())
    second_close = asyncio.create_task(renderer.close())
    await started.wait()
    release.set()
    await asyncio.gather(first_close, second_close)

    with pytest.raises(RendererError) as rejected:
        await job.future
    assert rejected.value.code is ErrorCode.UNAVAILABLE
    assert stale_calls == []
    assert renderer._active_process is None
    assert renderer._consumer_task is None


@pytest.mark.asyncio
async def test_rf10f_public_close_does_not_leak_cleanup_error_and_preserves_owner() -> None:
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

    async def failed_consumer_cleanup() -> None:
        await asyncio.sleep(0)
        raise ProcessGroupCleanupError("renderer-owned cleanup failed")

    renderer._consumer_task = asyncio.create_task(failed_consumer_cleanup())

    await renderer.close()
    await renderer.close()

    with pytest.raises(RendererError) as rejected:
        await job.future
    assert rejected.value.code is ErrorCode.UNAVAILABLE
    assert renderer._active_process is not None
    assert renderer._consumer_task is not None
    assert renderer._shutdown_task is not None
    assert renderer._shutdown_task.done()


@pytest.mark.asyncio
async def test_rf10i_cancelled_close_is_propagated_and_remains_retryable() -> None:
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

    async def consumer_waits_for_cleanup() -> None:
        started.set()
        await release.wait()
        renderer._active_process = None
        renderer._active_job = None

    renderer._consumer_task = asyncio.create_task(consumer_waits_for_cleanup())
    first_close = asyncio.create_task(renderer.close())
    await started.wait()
    first_close.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first_close

    consumer = renderer._consumer_task
    shutdown = renderer._shutdown_task
    assert consumer is not None
    assert shutdown is not None
    assert not consumer.cancelled()
    assert not shutdown.done()
    assert renderer._active_process is not None
    retry = asyncio.create_task(renderer.close())
    await asyncio.sleep(0)
    assert renderer._shutdown_task is shutdown
    assert not retry.done()
    release.set()
    await asyncio.wait_for(retry, timeout=1)
    assert renderer._consumer_task is None
    assert renderer._active_process is None
    assert renderer._active_job is None
    assert renderer._shutdown_task is None
