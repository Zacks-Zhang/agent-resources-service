from __future__ import annotations

import asyncio
import os
import resource
import stat
import sys
from dataclasses import replace
from pathlib import PurePosixPath
from types import SimpleNamespace
from typing import Any, cast

import pytest

from ars.plugin_runtime.l1.renderer import (
    ErrorCode,
    L1Renderer,
    RendererError,
    RendererLimits,
    sandbox,
    supervisor,
)
from ars.plugin_runtime.l1.renderer import ipc as ipc_module
from ars.plugin_runtime.l1.renderer import reaper as reaper_module
from ars.plugin_runtime.l1.renderer.ipc import exchange_worker
from ars.plugin_runtime.l1.renderer.request import RendererRequest
from ars.plugin_runtime.l1.renderer.supervisor import _Job


def _command(code: str) -> tuple[str, ...]:
    return (sys.executable, "-c", code)


def _fd_count() -> int:
    path = "/proc/self/fd" if os.path.exists("/proc/self/fd") else "/dev/fd"
    return len(os.listdir(path))


class _FakePid1Path:
    def __init__(self, value: str) -> None:
        self.value = value

    @property
    def name(self) -> str:
        return PurePosixPath(self.value).name

    def read_text(self) -> str:
        assert self.value == "/proc/1/comm"
        return "init\n"

    def read_bytes(self) -> bytes:
        assert self.value == "/proc/1/cmdline"
        return b"/usr/local/bin/python\0-c\0spoof\0"

    def resolve(self, *, strict: bool = False) -> _FakePid1Path:
        del strict
        if self.value == "/proc/1/exe":
            return _FakePid1Path("/usr/local/bin/python3.12")
        return self

    def stat(self) -> Any:
        return SimpleNamespace(
            st_mode=stat.S_IFREG | 0o755,
            st_uid=0,
            st_dev=10,
            st_ino=20,
        )


def test_spoofed_pid1_name_does_not_override_python_executable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(reaper_module.platform, "system", lambda: "Linux")
    monkeypatch.setattr(reaper_module, "Path", _FakePid1Path)
    monkeypatch.setattr(reaper_module, "pid_namespace_inode", lambda: 30)
    monkeypatch.setattr(reaper_module, "pid1_starttime", lambda: 40)

    capability = reaper_module.detect_pid1_reaper()

    assert capability.pid1_comm == "init"
    assert not capability.ready
    assert capability.matched_reaper is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "changed_field",
    ["executable_path", "device", "inode", "mode", "uid"],
)
async def test_pid1_identity_cache_is_revalidated_before_spawn(
    changed_field: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cached = reaper_module.Pid1ReaperCapability(
        True,
        True,
        "docker-init",
        "docker-init",
        "/usr/sbin/docker-init",
        10,
        20,
        0o100755,
        0,
        30,
        40,
        "proc",
        readiness_nonce="0" * 32,
    )
    match changed_field:
        case "executable_path":
            changed = replace(cached, executable_path="/usr/bin/tini")
        case "device":
            changed = replace(cached, device=11)
        case "inode":
            changed = replace(cached, inode=21)
        case "mode":
            changed = replace(cached, mode=0o100700)
        case "uid":
            changed = replace(cached, uid=1)
        case _:
            raise AssertionError(f"unexpected identity field: {changed_field}")
    monkeypatch.setattr(supervisor.platform, "system", lambda: "Linux")
    monkeypatch.setattr(supervisor, "detect_pid1_reaper", lambda: cached)
    renderer = L1Renderer()
    await renderer.__aenter__()
    monkeypatch.setattr(supervisor, "detect_pid1_reaper", lambda: changed)
    spawn_calls = 0

    async def unexpected_spawn(*args: object, **kwargs: object) -> object:
        nonlocal spawn_calls
        del args, kwargs
        spawn_calls += 1
        raise AssertionError("worker spawn must be blocked")

    monkeypatch.setattr(supervisor.asyncio, "create_subprocess_exec", unexpected_spawn)
    with pytest.raises(RendererError) as error:
        await renderer.parse_yaml("value: must-not-run\n")
    await renderer.close()

    assert error.value.code is ErrorCode.UNAVAILABLE
    assert spawn_calls == 0


@pytest.mark.asyncio
async def test_execute_revalidates_pid1_identity_at_the_spawn_boundary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cached = reaper_module.Pid1ReaperCapability(
        True,
        True,
        "docker-init",
        "docker-init",
        "/usr/sbin/docker-init",
        10,
        20,
        0o100755,
        0,
        30,
        40,
        "proc",
        readiness_nonce="0" * 32,
    )
    changed = replace(cached, inode=21)
    monkeypatch.setattr(supervisor.platform, "system", lambda: "Linux")
    monkeypatch.setattr(supervisor, "detect_pid1_reaper", lambda: cached)
    renderer = L1Renderer()
    await renderer.__aenter__()
    monkeypatch.setattr(supervisor, "detect_pid1_reaper", lambda: changed)
    spawn_calls = 0

    async def unexpected_spawn(*args: object, **kwargs: object) -> object:
        nonlocal spawn_calls
        del args, kwargs
        spawn_calls += 1
        raise AssertionError("changed PID1 identity must block spawn")

    monkeypatch.setattr(supervisor.asyncio, "create_subprocess_exec", unexpected_spawn)
    loop = asyncio.get_running_loop()
    job = _Job(
        request=RendererRequest("parse_yaml", source="value: ok\n"),
        future=loop.create_future(),
        queue_deadline=loop.time() + 1,
        execution_deadline=loop.time() + 1,
    )
    with pytest.raises(RendererError) as error:
        await renderer._execute(job)
    await renderer.close()

    assert error.value.code is ErrorCode.UNAVAILABLE
    assert spawn_calls == 0


class _ExecutablePath:
    def __init__(
        self,
        value: str,
        *,
        mode: int = stat.S_IFREG | 0o755,
        uid: int = 0,
        error: OSError | None = None,
    ) -> None:
        self.value = value
        self.mode = mode
        self.uid = uid
        self.error = error

    def __str__(self) -> str:
        return self.value

    @property
    def name(self) -> str:
        return PurePosixPath(self.value).name

    @property
    def parent(self) -> PurePosixPath:
        return PurePosixPath(self.value).parent

    def stat(self) -> Any:
        if self.error is not None:
            raise self.error
        return SimpleNamespace(st_mode=self.mode, st_uid=self.uid, st_dev=10, st_ino=20)


@pytest.mark.parametrize(
    ("path", "accepted"),
    [
        (_ExecutablePath("/usr/sbin/docker-init"), True),
        (None, False),
        (_ExecutablePath("/usr/sbin/docker-init (deleted)"), False),
        (_ExecutablePath("/tmp/docker-init"), False),
        (_ExecutablePath("/usr/bin/python"), False),
        (_ExecutablePath("/usr/bin/tini", error=OSError("missing")), False),
        (_ExecutablePath("/usr/bin/tini", mode=stat.S_IFDIR | 0o755), False),
        (_ExecutablePath("/usr/bin/tini", uid=1000), False),
        (_ExecutablePath("/usr/bin/tini", mode=stat.S_IFREG | 0o775), False),
    ],
)
def test_pid1_executable_requires_trusted_root_owned_immutable_file(
    path: Any,
    accepted: bool,
) -> None:
    identity = reaper_module._executable_identity(path)
    assert (identity is not None) is accepted
    if identity is not None:
        assert identity.path == "/usr/sbin/docker-init"
        assert (identity.device, identity.inode) == (10, 20)


def test_pid1_identity_is_unavailable_without_a_complete_trusted_snapshot() -> None:
    incomplete = reaper_module.Pid1ReaperCapability(
        True,
        True,
        "docker-init",
        "docker-init",
    )
    assert incomplete.identity is None


@pytest.mark.parametrize("disposition", ["expired", "cancelled"])
@pytest.mark.asyncio
async def test_inactive_queue_entry_releases_its_live_slot(disposition: str) -> None:
    worker = _command(
        "import sys,time; "
        "sys.stdin.buffer.readline(); "
        "time.sleep(0.15); "
        'sys.stdout.write(\'{"event":"result","value":"ok"}\\n\'); '
        "sys.stdout.flush()"
    )
    renderer = L1Renderer(
        RendererLimits(queue_capacity=1, queue_wait_seconds=0.1, wall_time_seconds=1.0),
        _worker_command=worker,
    )
    first = asyncio.create_task(renderer.parse_yaml("value: first\n"))
    for _ in range(200):
        if renderer._active_process is not None:
            break
        await asyncio.sleep(0.01)
    assert renderer._active_process is not None

    inactive = asyncio.create_task(renderer.parse_yaml("value: inactive\n"))
    await asyncio.sleep(0)
    if disposition == "expired":
        with pytest.raises(RendererError) as inactive_error:
            await asyncio.wait_for(inactive, timeout=0.5)
        assert inactive_error.value.code is ErrorCode.UNAVAILABLE
    else:
        inactive.cancel()
        with pytest.raises(asyncio.CancelledError):
            await inactive
        await asyncio.sleep(0)

    assert renderer._queue.qsize() == 0
    assert await first == "ok"

    replacement_error: ErrorCode | None = None
    replacement_result: object = None
    replacement = asyncio.create_task(renderer.parse_yaml("value: replacement\n"))
    try:
        replacement_result = await asyncio.wait_for(replacement, timeout=1.0)
    except RendererError as error:
        replacement_error = error.code
    finally:
        await renderer.close()
        await asyncio.gather(first, inactive, replacement, return_exceptions=True)

    assert replacement_error is None
    assert replacement_result == "ok"


@pytest.mark.parametrize(
    "kind",
    [
        resource.RLIMIT_FSIZE,
        resource.RLIMIT_NOFILE,
        getattr(resource, "RLIMIT_AS", 1024),
    ],
)
def test_limit_does_not_raise_a_stricter_inherited_soft_limit(
    kind: int,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    inherited = {kind: (8, 64)}
    monkeypatch.setattr(sandbox.resource, "getrlimit", inherited.__getitem__)
    monkeypatch.setattr(
        sandbox.resource,
        "setrlimit",
        inherited.__setitem__,
    )

    sandbox._limit(kind, 16)

    assert inherited[kind] == (8, 16)


def test_cpu_limit_preserves_a_stricter_inherited_hard_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    inherited = {resource.RLIMIT_CPU: (1, 1)}
    monkeypatch.setattr(sandbox.resource, "getrlimit", inherited.__getitem__)
    monkeypatch.setattr(
        sandbox.resource,
        "setrlimit",
        inherited.__setitem__,
    )

    sandbox._set_cpu_limit(1)

    assert inherited[resource.RLIMIT_CPU] == (1, 1)


@pytest.mark.parametrize(
    ("inherited", "cap", "expected"),
    [
        ((resource.RLIM_INFINITY, resource.RLIM_INFINITY), 16, (16, 16)),
        ((8, 64), 16, (8, 16)),
        ((32, 64), 16, (16, 16)),
        ((resource.RLIM_INFINITY, 8), 16, (8, 8)),
        ((4, resource.RLIM_INFINITY), 16, (4, 16)),
    ],
)
def test_limit_formula_only_ever_lowers_inherited_limits(
    inherited: tuple[int, int],
    cap: int,
    expected: tuple[int, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    current = {(resource.RLIMIT_NOFILE): inherited}
    monkeypatch.setattr(sandbox.resource, "getrlimit", current.__getitem__)
    monkeypatch.setattr(
        sandbox.resource,
        "setrlimit",
        current.__setitem__,
    )
    sandbox._limit(resource.RLIMIT_NOFILE, cap)
    assert current[resource.RLIMIT_NOFILE] == expected


@pytest.mark.parametrize(
    ("inherited", "expected"),
    [
        ((resource.RLIM_INFINITY, resource.RLIM_INFINITY), (1, 2)),
        ((1, resource.RLIM_INFINITY), (1, 2)),
        ((0, 10), (0, 2)),
        ((2, 4), (1, 2)),
        ((1, 1), (1, 1)),
        ((resource.RLIM_INFINITY, 1), (1, 1)),
    ],
)
def test_cpu_limit_formula_preserves_stricter_and_infinite_soft_limits(
    inherited: tuple[int, int],
    expected: tuple[int, int],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    current = {resource.RLIMIT_CPU: inherited}
    monkeypatch.setattr(sandbox.resource, "getrlimit", current.__getitem__)
    monkeypatch.setattr(
        sandbox.resource,
        "setrlimit",
        current.__setitem__,
    )
    sandbox._set_cpu_limit(1)
    assert current[resource.RLIMIT_CPU] == expected


@pytest.mark.asyncio
async def test_missing_deadline_does_not_spawn_and_leaks_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    renderer = L1Renderer(_worker_command=_command("import time; time.sleep(30)"))
    loop = asyncio.get_running_loop()
    job = _Job(
        request=RendererRequest("parse_yaml", source="value: ok\n"),
        future=loop.create_future(),
        queue_deadline=loop.time() + 1,
    )
    original_spawn = asyncio.create_subprocess_exec
    spawn_calls = 0

    async def recording_spawn(*args: object, **kwargs: object) -> object:
        nonlocal spawn_calls
        spawn_calls += 1
        return await cast(Any, original_spawn)(*args, **kwargs)

    monkeypatch.setattr(supervisor.asyncio, "create_subprocess_exec", recording_spawn)
    baseline_tasks = set(asyncio.all_tasks())
    baseline_fds = _fd_count()
    observed: dict[str, object] = {}
    try:
        with pytest.raises(RendererError) as error:
            await renderer._execute(job)
        observed.update(
            code=error.value.code,
            spawn_calls=spawn_calls,
            active_process=renderer._active_process,
            leaked_tasks=[task for task in asyncio.all_tasks() if task not in baseline_tasks],
            fd_delta=_fd_count() - baseline_fds,
        )
    finally:
        await renderer.close()
        monkeypatch.undo()

    assert observed == {
        "code": ErrorCode.WORKER_CRASHED,
        "spawn_calls": 0,
        "active_process": None,
        "leaked_tasks": [],
        "fd_delta": 0,
    }


@pytest.mark.asyncio
async def test_expired_execution_deadline_does_not_spawn(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    renderer = L1Renderer()
    loop = asyncio.get_running_loop()
    job = _Job(
        request=RendererRequest("parse_yaml", source="value: ok\n"),
        future=loop.create_future(),
        queue_deadline=loop.time() + 1,
        execution_deadline=loop.time() - 1,
    )
    spawn_calls = 0

    async def unexpected_spawn(*args: object, **kwargs: object) -> object:
        nonlocal spawn_calls
        del args, kwargs
        spawn_calls += 1
        raise AssertionError("expired job must not spawn")

    monkeypatch.setattr(supervisor.asyncio, "create_subprocess_exec", unexpected_spawn)
    with pytest.raises(RendererError) as error:
        await renderer._execute(job)
    await renderer.close()
    assert error.value.code is ErrorCode.TIMEOUT
    assert spawn_calls == 0


@pytest.mark.parametrize("fail_on", [1, 2])
@pytest.mark.asyncio
async def test_process_is_cleaned_when_exchange_or_abort_task_creation_fails(
    fail_on: int,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    renderer = L1Renderer(_worker_command=_command("import time; time.sleep(30)"))
    loop = asyncio.get_running_loop()
    job = _Job(
        request=RendererRequest("parse_yaml", source="value: ok\n"),
        future=loop.create_future(),
        queue_deadline=loop.time() + 1,
        execution_deadline=loop.time() + 1,
    )
    original_create_task = asyncio.create_task
    task_calls = 0
    baseline_tasks = set(asyncio.all_tasks())
    baseline_fds = _fd_count()

    def failing_create_task(coro: Any, *args: object, **kwargs: object) -> Any:
        nonlocal task_calls
        task_calls += 1
        if task_calls == fail_on:
            coro.close()
            raise RuntimeError("task creation failed")
        return cast(Any, original_create_task)(coro, *args, **kwargs)

    async def verified(deadline: float | None = None) -> None:
        del deadline

    monkeypatch.setattr(renderer, "_verify_available", verified)
    monkeypatch.setattr(supervisor.asyncio, "create_task", failing_create_task)
    observed: dict[str, object] = {}
    try:
        with pytest.raises(RuntimeError, match="task creation failed"):
            await renderer._execute(job)
        observed.update(
            active_process=renderer._active_process,
            leaked_tasks=[task for task in asyncio.all_tasks() if task not in baseline_tasks],
            fd_delta=_fd_count() - baseline_fds,
        )
    finally:
        monkeypatch.undo()
        await renderer.close()

    assert observed == {
        "active_process": None,
        "leaked_tasks": [],
        "fd_delta": 0,
    }


@pytest.mark.parametrize("fail_on", [1, 2, 3, 4])
@pytest.mark.asyncio
async def test_exchange_cleans_tasks_when_an_internal_task_creation_fails(
    fail_on: int,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Stream:
        def write(self, data: bytes, /) -> None:
            del data

        async def drain(self) -> None:
            pass

        def close(self) -> None:
            pass

    class Process:
        pid = 1
        returncode = None
        stdin = Stream()
        stdout = object()
        stderr = object()

        async def wait(self) -> int:
            await asyncio.Event().wait()
            return 0

    async def never(*args: object, **kwargs: object) -> object:
        del args, kwargs
        await asyncio.Event().wait()

    monkeypatch.setattr(ipc_module, "write_request", never)
    monkeypatch.setattr(ipc_module, "read_response", never)
    monkeypatch.setattr(ipc_module, "drain_stderr", never)
    original_create_task = asyncio.create_task
    calls = 0
    baseline = set(asyncio.all_tasks())

    def failing_create_task(coro: Any, *args: object, **kwargs: object) -> Any:
        nonlocal calls
        calls += 1
        if calls == fail_on:
            coro.close()
            raise RuntimeError("internal task creation failed")
        return cast(Any, original_create_task)(coro, *args, **kwargs)

    monkeypatch.setattr(supervisor.asyncio, "create_task", failing_create_task)
    with pytest.raises(RuntimeError, match="internal task creation failed"):
        await exchange_worker(
            cast(Any, Process()),
            RendererRequest("parse_yaml", source="value: ok\n"),
            RendererLimits(),
        )
    await asyncio.sleep(0)

    assert [task for task in asyncio.all_tasks() if task not in baseline] == []
