from __future__ import annotations

import asyncio
import os
import sys
import time
from typing import Any, cast

import pytest

from ars.plugin_runtime.l1.renderer import (
    ErrorCode,
    L1Renderer,
    RendererError,
    RendererLimits,
    availability,
    process_group,
    supervisor,
)
from ars.plugin_runtime.l1.renderer.reaper import Pid1ReaperCapability
from ars.plugin_runtime.l1.renderer.request import RendererRequest
from ars.plugin_runtime.l1.renderer.supervisor import _Job


def _fd_count() -> int:
    path = "/proc/self/fd" if os.path.exists("/proc/self/fd") else "/dev/fd"
    return len(os.listdir(path))


def _test_capability() -> Pid1ReaperCapability:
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


def test_rf10i_constructor_does_not_run_blocking_pid1_detection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(supervisor.platform, "system", lambda: "Linux")

    def unexpected_detection() -> Pid1ReaperCapability:
        raise AssertionError("constructor must defer PID1 detection")

    monkeypatch.setattr(supervisor, "detect_pid1_reaper", unexpected_detection)

    renderer = L1Renderer()

    assert renderer._pid1_reaper is None


@pytest.mark.asyncio
async def test_rf10i_non_linux_availability_needs_no_capability(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(supervisor.platform, "system", lambda: "Darwin")
    renderer = L1Renderer()

    await renderer._verify_available()

    assert renderer._pid1_reaper is None


@pytest.mark.asyncio
async def test_rf10i_non_linux_skips_pid1_identity_revalidation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(availability.platform, "system", lambda: "Darwin")
    capability = _test_capability()

    def unexpected_call(*args: object) -> bool:
        raise AssertionError(f"non-Linux verification must not run: {args}")

    def unexpected_detector() -> Pid1ReaperCapability:
        raise AssertionError("non-Linux detector must not run")

    await availability.verify_renderer_available(
        capability,
        None,
        detector=unexpected_detector,
        verifier=unexpected_call,
    )
    assert (
        await availability.resolve_renderer_capability(
            None,
            detector=lambda: capability,
        )
        is capability
    )


@pytest.mark.asyncio
async def test_rf10i_capability_resolution_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(availability.platform, "system", lambda: "Linux")

    def failing_detector() -> Pid1ReaperCapability:
        raise RuntimeError("internal detector error")

    with pytest.raises(RendererError) as failed:
        await availability.resolve_renderer_capability(None, detector=failing_detector)
    assert failed.value.code is ErrorCode.UNAVAILABLE

    with pytest.raises(RendererError) as invalid:
        await availability.resolve_renderer_capability(
            None,
            detector=lambda: cast(Any, object()),
        )
    assert invalid.value.code is ErrorCode.UNAVAILABLE

    with pytest.raises(RendererError) as expired:
        await availability.resolve_renderer_capability(
            asyncio.get_running_loop().time(),
            detector=_test_capability,
        )
    assert expired.value.code is ErrorCode.TIMEOUT


async def _run_revalidation_probe(
    monkeypatch: pytest.MonkeyPatch,
    *,
    revalidation_seconds: float,
    wall_time_seconds: float,
    worker_command: tuple[str, ...] | None,
) -> tuple[dict[str, object], int]:
    original_spawn = asyncio.create_subprocess_exec
    spawn_calls = 0

    async def recording_spawn(*args: object, **kwargs: object) -> object:
        nonlocal spawn_calls
        command = tuple(args)
        is_namespace_scan = command[: len(process_group.NAMESPACE_SCAN_COMMAND)] == (
            process_group.NAMESPACE_SCAN_COMMAND
        )
        if worker_command is None:
            is_worker = not is_namespace_scan
        else:
            is_worker = command[: len(worker_command)] == worker_command
        if is_worker:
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
        _test_capability,
    )
    monkeypatch.setattr(supervisor, "verify_pid1_reaper_identity", slow_identity_verification)
    monkeypatch.setattr(supervisor.asyncio, "create_subprocess_exec", recording_spawn)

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
    return observed, spawn_calls


@pytest.mark.asyncio
async def test_rf10e_deadline_is_rechecked_after_slow_pid1_verification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    observed, spawn_calls = await _run_revalidation_probe(
        monkeypatch,
        revalidation_seconds=0.08,
        wall_time_seconds=0.02,
        worker_command=(sys.executable, "-c", "import time; time.sleep(30)"),
    )

    assert observed["code"] is ErrorCode.TIMEOUT
    assert spawn_calls == 0
    assert observed["active_process"] is None
    assert observed["leaked_tasks"] == []
    assert observed["fd_delta"] == 0
    assert cast(int, observed["heartbeat_ticks"]) > 0


@pytest.mark.asyncio
async def test_rf10i_revalidation_exception_maps_to_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(supervisor.platform, "system", lambda: "Linux")
    monkeypatch.setattr(supervisor, "detect_pid1_reaper", _test_capability)
    monkeypatch.setattr(
        supervisor,
        "verify_pid1_reaper_identity",
        lambda cached, detector=None: (_ for _ in ()).throw(RuntimeError("internal")),
    )
    renderer = L1Renderer()

    with pytest.raises(RendererError) as error:
        await renderer.parse_yaml("value: rejected\n")
    await renderer.close()

    assert error.value.code is ErrorCode.UNAVAILABLE


@pytest.mark.asyncio
async def test_rf10i_verification_crossing_deadline_maps_to_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(supervisor.platform, "system", lambda: "Linux")
    monkeypatch.setattr(supervisor, "detect_pid1_reaper", _test_capability)
    monkeypatch.setattr(
        supervisor,
        "verify_pid1_reaper_identity",
        lambda cached, detector=None: time.sleep(0.01) or True,
    )

    async def wait_ignoring_timeout(
        tasks: set[asyncio.Task[object]], timeout: float
    ) -> tuple[set, set]:
        del timeout
        for task in tasks:
            await task
        return tasks, set()

    monkeypatch.setattr(supervisor.asyncio, "wait", wait_ignoring_timeout)
    renderer = L1Renderer()

    with pytest.raises(RendererError) as error:
        await renderer._verify_available(asyncio.get_running_loop().time())
    await renderer.close()

    assert error.value.code is ErrorCode.TIMEOUT


@pytest.mark.asyncio
async def test_rf10h_completed_detection_past_deadline_maps_to_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(availability.platform, "system", lambda: "Linux")

    async def wait_after_completion(
        tasks: set[asyncio.Task[object]],
        timeout: float,
    ) -> tuple[set[asyncio.Task[object]], set[asyncio.Task[object]]]:
        del timeout
        for task in tasks:
            await task
        return tasks, set()

    monkeypatch.setattr(availability.asyncio, "wait", wait_after_completion)
    loop = asyncio.get_running_loop()
    with pytest.raises(RendererError) as error:
        await availability.resolve_renderer_capability(
            loop.time() + 0.001,
            detector=lambda: time.sleep(0.002) or _test_capability(),
        )
    assert error.value.code is ErrorCode.TIMEOUT


@pytest.mark.asyncio
async def test_rf10h_completed_verification_past_deadline_maps_to_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(availability.platform, "system", lambda: "Linux")

    async def cross_deadline(
        operation: object,
        deadline: float | None,
    ) -> object:
        del operation, deadline
        await asyncio.sleep(0.002)
        return True

    monkeypatch.setattr(availability, "_bounded_thread", cross_deadline)
    loop = asyncio.get_running_loop()
    with pytest.raises(RendererError) as error:
        await availability.verify_renderer_available(
            _test_capability(),
            loop.time() + 0.001,
            detector=_test_capability,
            verifier=lambda cached, detector: time.sleep(0.002) or True,
        )
    assert error.value.code is ErrorCode.TIMEOUT


@pytest.mark.asyncio
async def test_rf10i_execute_rechecks_deadline_after_async_verification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    renderer = L1Renderer()

    async def slow_verification(deadline: float | None = None) -> None:
        del deadline
        await asyncio.sleep(0.01)

    monkeypatch.setattr(renderer, "_verify_available", slow_verification)
    loop = asyncio.get_running_loop()
    job = _Job(
        request=RendererRequest("parse_yaml", source="value: ok\n"),
        future=loop.create_future(),
        queue_deadline=loop.time() + 1,
        execution_deadline=loop.time() + 0.001,
    )

    with pytest.raises(RendererError) as error:
        await renderer._execute(job)

    assert error.value.code is ErrorCode.TIMEOUT


@pytest.mark.asyncio
async def test_rf10i_cancellation_during_verification_never_spawns(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    renderer = L1Renderer()
    started = asyncio.Event()
    release = asyncio.Event()

    async def slow_verification(deadline: float | None = None) -> None:
        del deadline
        started.set()
        await release.wait()

    spawn_calls: list[tuple[object, ...]] = []

    async def unexpected_spawn(*args: object, **kwargs: object) -> object:
        spawn_calls.append(args)
        raise AssertionError(f"cancelled job must not spawn: {args} {kwargs}")

    monkeypatch.setattr(renderer, "_verify_available", slow_verification)
    monkeypatch.setattr(supervisor.asyncio, "create_subprocess_exec", unexpected_spawn)
    operation = asyncio.create_task(renderer.parse_yaml("value: cancelled\n"))
    await started.wait()
    operation.cancel()
    with pytest.raises(asyncio.CancelledError):
        await operation
    release.set()

    await renderer.close()
    assert spawn_calls == []


@pytest.mark.asyncio
async def test_rf10e_live_deadline_still_spawns_after_pid1_verification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    observed, spawn_calls = await _run_revalidation_probe(
        monkeypatch,
        revalidation_seconds=0.01,
        wall_time_seconds=2.0,
        worker_command=None,
    )

    assert observed["result"] == {"value": "ok"}
    assert spawn_calls == 1
    assert observed["active_process"] is None
    assert observed["leaked_tasks"] == []
    assert observed["fd_delta"] == 0
