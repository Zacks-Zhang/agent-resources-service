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
    supervisor,
)
from ars.plugin_runtime.l1.renderer.request import RendererRequest
from ars.plugin_runtime.l1.renderer.supervisor import _Job


def _fd_count() -> int:
    path = "/proc/self/fd" if os.path.exists("/proc/self/fd") else "/dev/fd"
    return len(os.listdir(path))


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
    try:
        await renderer._run_admitted_job(job)
        try:
            observed["result"] = job.future.result()
        except RendererError as error:
            observed["code"] = error.code
        observed.update(
            active_process=renderer._active_process,
            leaked_tasks=[task for task in asyncio.all_tasks() if task not in baseline_tasks],
            fd_delta=_fd_count() - baseline_fds,
        )
    finally:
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
