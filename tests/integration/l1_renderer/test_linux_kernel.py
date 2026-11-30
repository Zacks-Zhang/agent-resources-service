from __future__ import annotations

import os
import unittest

import pytest
from integration.l1_renderer.ci_adapter import github_actions_without_real_reaper
from integration.l1_renderer.support import inspect_linux_sandbox

from ars.plugin_runtime.l1.renderer import ErrorCode, L1Renderer, RendererError
from ars.plugin_runtime.l1.renderer.limits import MAX_OPEN_FILES
from ars.plugin_runtime.l1.renderer.reaper import detect_pid1_reaper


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
async def test_linux_sandbox_installation_failure_is_fail_closed() -> None:
    expect_failure = os.environ.get("ARS_EXPECT_SANDBOX_UNAVAILABLE") == "1"
    async with L1Renderer() as renderer:
        if expect_failure:
            with pytest.raises(RendererError) as error:
                await renderer.parse_yaml("value: must-not-run\n")
            assert error.value.code is ErrorCode.UNAVAILABLE
        else:
            assert await renderer.parse_yaml("value: allowed\n") == {"value": "allowed"}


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
