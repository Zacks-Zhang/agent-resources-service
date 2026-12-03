from __future__ import annotations

import contextlib
import functools
import os
import signal
import subprocess
import sys
from typing import Any

import pytest

from ars.plugin_runtime.l1.renderer import L1Renderer, process_group, sandbox, supervisor
from ars.plugin_runtime.l1.renderer import process as process_module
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
sandbox.execution_namespace_ready = lambda: True
raise SystemExit(worker.main())
"""

_NAMESPACE_PROBE = r"""
import ctypes
import os

CLONE_NEWNS = 0x00020000
CLONE_NEWUSER = 0x10000000
CLONE_NEWPID = 0x20000000
MS_PRIVATE = 1 << 18
MS_REC = 1 << 14


def unshare(flags):
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(flags) != 0:
        raise OSError(ctypes.get_errno(), "unshare failed")


def write_map(path, value):
    with open(path, "w", encoding="ascii") as stream:
        stream.write(value)


unshare(CLONE_NEWUSER)
write_map("/proc/self/uid_map", f"0 {os.geteuid()} 1\n")
write_map("/proc/self/setgroups", "deny")
write_map("/proc/self/gid_map", f"0 {os.getegid()} 1\n")
unshare(CLONE_NEWNS)
libc = ctypes.CDLL(None, use_errno=True)
if libc.mount(None, b"/", None, MS_REC | MS_PRIVATE, None) != 0:
    raise OSError(ctypes.get_errno(), "private mount failed")
unshare(CLONE_NEWPID)
read_fd, write_fd = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(read_fd)
    os.write(write_fd, f"{os.getpid()}".encode("ascii"))
    os.close(write_fd)
    os._exit(0)
os.close(write_fd)
assert os.read(read_fd, 32) == b"1"
os.close(read_fd)
os.waitpid(pid, 0)
"""


def github_actions_without_real_reaper() -> bool:
    return os.environ.get("GITHUB_ACTIONS") == "true" and not detect_pid1_reaper().ready


def _execution_namespace_is_available() -> bool:
    if not sys.platform.startswith("linux"):
        return True
    completed = subprocess.run(
        [sys.executable, "-I", "-c", _NAMESPACE_PROBE],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=5,
        check=False,
    )
    return completed.returncode == 0


def _install_namespace_free_adapter(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        process_module,
        "SENTINEL_PROGRAM",
        process_module.SENTINEL_PROGRAM.replace(
            "\nenter_execution_namespaces()\n",
            "\npass\n",
            1,
        ),
    )

    def synthetic_group_kill(owner: process_group.ProcessGroupSentinel) -> None:
        if owner.signal_sent:
            return
        with contextlib.suppress(ProcessLookupError):
            os.killpg(owner.sentinel_pid, signal.SIGKILL)
        owner.signal_sent = True

    monkeypatch.setattr(process_group, "kill_owned_process_group", synthetic_group_kill)


def install_github_actions_pid1_adapter(
    monkeypatch: pytest.MonkeyPatch,
    *,
    actual_ready: bool | None = None,
) -> bool:
    """Install CI-host-only PID1 and pidfd seams for behavior tests.

    GitHub-hosted runners do not provide a production PID1 reaper or the
    privileged namespace operations used by production. The fixed CI Python
    distribution still provides real pidfd APIs, so this adapter only substitutes
    PID1 readiness and namespace availability. Missing pidfd support is never
    synthesized or silently downgraded.
    """
    if os.environ.get("GITHUB_ACTIONS") != "true":
        return False
    ready = detect_pid1_reaper().ready if actual_ready is None else actual_ready
    namespace_available = _execution_namespace_is_available()
    if ready and namespace_available:
        return False

    monkeypatch.setattr(supervisor, "detect_pid1_reaper", lambda: _SYNTHETIC_PID1)
    monkeypatch.setattr(sandbox, "detect_pid1_reaper", lambda: _SYNTHETIC_PID1)
    monkeypatch.setattr(process_module, "verify_execution_namespace_init", lambda pid: None)
    monkeypatch.setattr(process_module, "execution_namespace_inode", lambda pid: -1)
    if not namespace_available:
        _install_namespace_free_adapter(monkeypatch)

    async def presence_only_group_gone(
        owner: process_group.ProcessGroupSentinel,
        *,
        timeout_seconds: float = process_group.GROUP_WAIT_SECONDS,
        namespace_scanner: object | None = None,
    ) -> bool:
        del namespace_scanner
        return await process_group._wait_presence_closed(owner.presence_fd, timeout_seconds)

    monkeypatch.setattr(process_group, "wait_process_group_gone", presence_only_group_gone)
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
