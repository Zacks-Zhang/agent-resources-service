from __future__ import annotations

import functools
import os
import sys
from typing import Any

import pytest

from ars.plugin_runtime.l1.renderer import L1Renderer, process_group, sandbox, supervisor
from ars.plugin_runtime.l1.renderer.reaper import Pid1ReaperCapability, detect_pid1_reaper

_SYNTHETIC_PID1 = Pid1ReaperCapability(
    required=True,
    ready=True,
    pid1_comm="github-actions-test",
    matched_reaper="github-actions-test",
    executable_path="/github-actions/test-only-init",
    device=0,
    inode=0,
    mode=0o100755,
    uid=0,
    pid_namespace_inode=30,
    pid1_starttime=40,
    source="github-actions-test",
    readiness_nonce="0" * 32,
    monitor_socket_name="ars-l1-pid1-monitor-" + "0" * 32,
)
_WORKER_BOOTSTRAP = """
from ars.plugin_runtime.l1.renderer import sandbox, worker
from ars.plugin_runtime.l1.renderer.reaper import Pid1ReaperCapability

capability = Pid1ReaperCapability(
    required=True,
    ready=True,
    pid1_comm="github-actions-test",
    matched_reaper="github-actions-test",
    executable_path="/github-actions/test-only-init",
    device=0,
    inode=0,
    mode=0o100755,
    uid=0,
    pid_namespace_inode=30,
    pid1_starttime=40,
    source="github-actions-test",
    readiness_nonce="0" * 32,
    monitor_socket_name="ars-l1-pid1-monitor-" + "0" * 32,
)
sandbox.detect_pid1_reaper = lambda: capability
raise SystemExit(worker.main())
"""


def github_actions_without_real_reaper() -> bool:
    return os.environ.get("GITHUB_ACTIONS") == "true" and not detect_pid1_reaper().ready


def _pidfd_is_available() -> bool:
    pidfd_open = getattr(os, "pidfd_open", None)
    if pidfd_open is None:
        return False
    try:
        descriptor = int(pidfd_open(os.getpid()))
    except OSError:
        return False
    os.close(descriptor)
    return True


def install_github_actions_pid1_adapter(
    monkeypatch: pytest.MonkeyPatch,
    *,
    actual_ready: bool | None = None,
) -> bool:
    """Install CI-host-only PID1 and pidfd seams for behavior tests.

    GitHub-hosted runners do not provide a production reaper or a usable
    pidfd API. These adapters are deliberately absent from production code and
    are gated only by the CI platform's GITHUB_ACTIONS marker plus an actually
    unusable PID1. A synthetic GROUP descriptor is sufficient only for hosted
    behavior tests; production Linux continues to require a real pidfd.
    """
    if os.environ.get("GITHUB_ACTIONS") != "true":
        return False
    ready = detect_pid1_reaper().ready if actual_ready is None else actual_ready
    if ready:
        return False

    monkeypatch.setattr(supervisor, "detect_pid1_reaper", lambda: _SYNTHETIC_PID1)
    monkeypatch.setattr(sandbox, "detect_pid1_reaper", lambda: _SYNTHETIC_PID1)

    async def presence_only_group_gone(
        owner: process_group.ProcessGroupSentinel,
        *,
        timeout_seconds: float = process_group.GROUP_WAIT_SECONDS,
    ) -> bool:
        return await process_group._wait_presence_closed(owner.presence_fd, timeout_seconds)

    monkeypatch.setattr(process_group, "wait_process_group_gone", presence_only_group_gone)
    if sys.platform.startswith("linux") and not _pidfd_is_available():
        original_pidfd_open = process_group._open_pidfd

        @functools.wraps(original_pidfd_open)
        def synthetic_pidfd_open(pid: int, flags: int = 0) -> int:
            del pid, flags
            return os.open(os.devnull, os.O_RDONLY | os.O_CLOEXEC)

        monkeypatch.setattr(process_group, "_open_pidfd", synthetic_pidfd_open)
        original_pidfd_is_live = process_group._pidfd_is_live

        @functools.wraps(original_pidfd_is_live)
        def synthetic_pidfd_is_live(fd: int) -> bool:
            del fd
            return True

        monkeypatch.setattr(process_group, "_pidfd_is_live", synthetic_pidfd_is_live)

    original_init = L1Renderer.__init__

    @functools.wraps(original_init)
    def adapted_init(
        self: L1Renderer,
        limits: Any = None,
        *,
        _worker_command: tuple[str, ...] | None = None,
    ) -> None:
        command = _worker_command
        if command is None:
            command = (sys.executable, "-c", _WORKER_BOOTSTRAP)
        original_init(self, limits, _worker_command=command)

    monkeypatch.setattr(L1Renderer, "__init__", adapted_init)
    return True
