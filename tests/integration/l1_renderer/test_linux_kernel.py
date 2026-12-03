from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

import pytest
from integration.l1_renderer.ci_adapter import github_actions_without_real_reaper
from integration.l1_renderer.support import inspect_linux_sandbox, run_nonroot_launcher_probe

from ars.plugin_runtime.l1.renderer import ErrorCode, L1Renderer, RendererError
from ars.plugin_runtime.l1.renderer.limits import MAX_OPEN_FILES
from ars.plugin_runtime.l1.renderer.reaper import detect_pid1_reaper

_NONROOT_ID = 1000
_READINESS_NONCE_LENGTH = 32


def _fd_count() -> int:
    return len(os.listdir("/proc/self/fd"))


def _children() -> list[int]:
    path = f"/proc/{os.getpid()}/task/{os.getpid()}/children"
    return sorted(int(value) for value in Path(path).read_text(encoding="ascii").split())


@pytest.mark.skipif(os.uname().sysname != "Linux", reason="real Linux kernel check")
def test_linux_rlimits_and_seccomp_report_are_enforced() -> None:
    if github_actions_without_real_reaper():
        raise unittest.SkipTest(
            "GitHub-host PID1 is not a production reaper; use explicit Docker --init"
        )
    report = inspect_linux_sandbox()
    assert report.cpu_limit_seconds <= 1
    assert report.address_space_bytes <= 128 * 1024 * 1024
    assert report.open_files <= MAX_OPEN_FILES
    assert report.no_new_privs
    assert report.seccomp
    assert report.network_blocked
    assert report.subprocess_blocked
    assert report.file_open_blocked
    assert report.pid1_reaper


@pytest.mark.asyncio
@pytest.mark.skipif(os.uname().sysname != "Linux", reason="Linux sandbox gate")
async def test_linux_sandbox_installation_failure_is_fail_closed(tmp_path: Path) -> None:
    expect_failure = os.environ.get("ARS_EXPECT_SANDBOX_UNAVAILABLE") == "1"
    marker = tmp_path / "no-init-worker-ran"
    worker_command = (
        sys.executable,
        "-c",
        "from pathlib import Path\n" + f"Path({str(marker)!r}).write_text('ran')",
    )
    renderer = L1Renderer(
        _worker_command=worker_command if expect_failure else None,
    )
    baseline_children = _children()
    baseline_fds = _fd_count()
    if expect_failure:
        with pytest.raises(RendererError) as error:
            async with renderer:
                await renderer.parse_yaml("value: must-not-run\n")
        assert error.value.code is ErrorCode.UNAVAILABLE
        assert not marker.exists()
        assert _children() == baseline_children
        assert _fd_count() == baseline_fds
        await renderer.close()
    else:
        async with renderer:
            assert await renderer.parse_yaml("value: allowed\n") == {"value": "allowed"}


@pytest.mark.asyncio
@pytest.mark.skipif(os.uname().sysname != "Linux", reason="Linux sandbox gate")
async def test_linux_worker_sandbox_failure_is_fail_closed() -> None:
    if os.environ.get("ARS_EXPECT_WORKER_SANDBOX_UNAVAILABLE") != "1":
        raise unittest.SkipTest("requires a Linux profile that breaks worker sandbox setup")
    baseline_children = _children()
    baseline_fds = _fd_count()
    renderer = L1Renderer()

    with pytest.raises(RendererError) as error:
        await renderer.parse_yaml("value: must-not-run\n")
    await renderer.close()

    assert error.value.code is ErrorCode.UNAVAILABLE
    assert _children() == baseline_children
    assert renderer._active_process is None
    assert renderer._consumer_task is None
    assert _fd_count() == baseline_fds


@pytest.mark.asyncio
@pytest.mark.skipif(os.uname().sysname != "Linux", reason="Linux PID1 reaper gate")
async def test_linux_pid1_reaper_gate() -> None:
    if github_actions_without_real_reaper():
        raise unittest.SkipTest("real PID1 behavior requires explicit Docker --init/no-init")
    expected = os.environ.get("ARS_EXPECT_PID1_REAPER")
    capability = detect_pid1_reaper()
    if expected == "missing":
        assert capability.required
        assert not capability.ready
        with pytest.raises(RendererError) as error:
            async with L1Renderer() as renderer:
                await renderer.parse_yaml("value: no\n")
        assert error.value.code is ErrorCode.UNAVAILABLE
    else:
        if expected == "ready":
            assert capability.required
            assert capability.ready
        elif not capability.ready:
            raise unittest.SkipTest("PID1 reaper missing without explicit negative expectation")
        async with L1Renderer() as renderer:
            assert await renderer.parse_yaml("value: allowed\n") == {"value": "allowed"}


@pytest.mark.skipif(
    os.uname().sysname != "Linux" or os.geteuid() != 0 or github_actions_without_real_reaper(),
    reason="root Linux PID1 with a non-root launcher probe is required",
)
def test_trusted_launcher_supports_root_pid1_with_nonroot_service() -> None:
    pid1_executable = Path("/proc/1/exe").resolve(strict=True)
    assert Path("/proc/1").stat().st_uid == 0
    assert pid1_executable.stat().st_uid == 0
    capability = detect_pid1_reaper()
    assert capability.ready
    assert capability.uid == 0

    report = run_nonroot_launcher_probe()

    assert report["uid"] == _NONROOT_ID
    assert report["gid"] == _NONROOT_ID
    assert report["groups"] == []
    assert report["result"] == {"value": "nonroot"}
    assert report["error"] is None
    assert report["children_before"] == []
    assert report["children_after"] == []
    capability = report["capability"]
    assert isinstance(capability, dict)
    assert capability["ready"] is True
    assert capability["source"] == "trusted-launcher"
    assert len(capability["readiness_nonce"]) == _READINESS_NONCE_LENGTH
