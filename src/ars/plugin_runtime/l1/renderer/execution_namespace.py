from __future__ import annotations

import os
import sys
from pathlib import Path

EXECUTION_NAMESPACE_FD_ENV = "ARS_L1_RENDERER_EXECUTION_NAMESPACE_FD"


def _read_namespace_pids(path: str) -> list[int]:
    try:
        lines = Path(path).read_text().splitlines()
    except (OSError, UnicodeError):
        return []
    for line in lines:
        if line.startswith("NSpid:"):
            try:
                return [int(value) for value in line.split()[1:]]
            except ValueError:
                return []
    return []


def _namespace_pids(pid: int) -> list[int]:
    return _read_namespace_pids(f"/proc/{pid}/status")


def _self_namespace_pids() -> list[int]:
    return _read_namespace_pids("/proc/self/status")


def verify_execution_namespace_init(pid: int) -> None:
    """Require the bound helper to be PID 1 in its execution namespace."""
    if not sys.platform.startswith("linux"):
        return
    if pid <= 1 or _namespace_pids(pid)[-1:] != [1]:
        raise OSError("renderer keeper is not an execution namespace init")


def execution_namespace_inode(pid: int) -> int:
    try:
        return os.stat(f"/proc/{pid}/ns/pid").st_ino
    except OSError as error:
        raise OSError("renderer execution namespace disappeared") from error


def execution_namespace_ready() -> bool:
    """Verify that this worker shares the supervisor-selected PID namespace."""
    if not sys.platform.startswith("linux"):
        return False
    raw_fd = os.environ.get(EXECUTION_NAMESPACE_FD_ENV)
    try:
        namespace_fd = int(raw_fd) if raw_fd is not None and raw_fd.isdecimal() else -1
        if namespace_fd < 0:
            return False
        supplied = os.fstat(namespace_fd).st_ino
        current = os.stat("/proc/self/ns/pid").st_ino
    except (OSError, ValueError):
        return False
    return (
        supplied == current
        and _self_namespace_pids()[-1:] != [1]
        and _namespace_pids(1)[-1:] == [1]
    )
