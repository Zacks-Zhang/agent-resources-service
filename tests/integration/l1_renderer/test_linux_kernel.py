from __future__ import annotations

import os

import pytest
from integration.l1_renderer.support import inspect_linux_sandbox

from ars.plugin_runtime.l1.renderer.limits import MAX_OPEN_FILES


@pytest.mark.skipif(os.uname().sysname != "Linux", reason="real Linux kernel check")
def test_linux_rlimits_and_seccomp_report_are_enforced() -> None:
    report = inspect_linux_sandbox()
    assert report.cpu_limit_seconds <= 1
    assert report.address_space_bytes <= 128 * 1024 * 1024
    assert report.open_files <= MAX_OPEN_FILES
    assert report.no_new_privs
    assert report.seccomp
    assert report.network_blocked
    assert report.subprocess_blocked
    assert report.file_open_blocked
