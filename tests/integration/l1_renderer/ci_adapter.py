from __future__ import annotations

import functools
import os
import sys
from typing import Any

import pytest

from ars.plugin_runtime.l1.renderer import L1Renderer, sandbox, supervisor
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


def install_github_actions_pid1_adapter(
    monkeypatch: pytest.MonkeyPatch,
    *,
    actual_ready: bool | None = None,
) -> bool:
    """Install a CI-host-only PID1 seam for behavior tests.

    GitHub-hosted runners do not provide a production reaper. This adapter is
    deliberately absent from production code and is gated only by the CI
    platform's GITHUB_ACTIONS marker plus an actually unusable PID1.
    """
    if os.environ.get("GITHUB_ACTIONS") != "true":
        return False
    ready = detect_pid1_reaper().ready if actual_ready is None else actual_ready
    if ready:
        return False

    monkeypatch.setattr(supervisor, "detect_pid1_reaper", lambda: _SYNTHETIC_PID1)
    monkeypatch.setattr(sandbox, "detect_pid1_reaper", lambda: _SYNTHETIC_PID1)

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
