from __future__ import annotations

import argparse
import ctypes
import fcntl
import json
import os
import platform
import secrets
import stat
import sys
from pathlib import Path
from typing import Any

from . import identity_monitor
from .reaper import (
    PID1_IDENTITY_FD_ENV,
    Pid1ReaperCapability,
    _executable_identity,
    detect_pid1_reaper,
    pid1_starttime,
    pid_namespace_inode,
)
from .sandbox import apply_no_new_privs

_IDENTITY_NAME = "ars-l1-pid1-identity"
_SCHEMA_VERSION = 1
_MAX_IDENTITY_BYTES = 4096
_READINESS_NONCE_LENGTH = 32
_F_ADD_SEALS = 1033
_F_GET_SEALS = 1034
_F_SEAL_SEAL = 0x0010
_F_SEAL_SHRINK = 0x0001
_F_SEAL_GROW = 0x0002
_F_SEAL_WRITE = 0x0008
_REQUIRED_SEALS = _F_SEAL_WRITE | _F_SEAL_GROW | _F_SEAL_SHRINK | _F_SEAL_SEAL
_REQUIRED_KEYS = frozenset(
    {
        "schema_version",
        "ready",
        "pid1_comm",
        "executable_path",
        "device",
        "inode",
        "mode",
        "uid",
        "pid_namespace_inode",
        "pid1_starttime",
        "readiness_nonce",
        "monitor_socket_name",
    }
)


def _unavailable(*, identity_fd: int | None = None) -> Pid1ReaperCapability:
    return Pid1ReaperCapability(
        required=True,
        ready=False,
        pid1_comm="",
        matched_reaper=None,
        source="trusted-launcher",
        identity_fd=identity_fd,
    )


def _identity_payload(
    capability: Pid1ReaperCapability,
    *,
    readiness_nonce: str | None = None,
    monitor_name: str | None = None,
) -> bytes:
    if not capability.required or not capability.ready or capability.identity is None:
        raise RuntimeError("trusted launcher requires a ready PID1 reaper identity")
    nonce = readiness_nonce or secrets.token_hex(16)
    monitor_socket_name = monitor_name or identity_monitor.socket_name(nonce)
    payload = {
        "schema_version": _SCHEMA_VERSION,
        "ready": True,
        "pid1_comm": capability.pid1_comm,
        "executable_path": capability.executable_path,
        "device": capability.device,
        "inode": capability.inode,
        "mode": capability.mode,
        "uid": capability.uid,
        "pid_namespace_inode": capability.pid_namespace_inode,
        "pid1_starttime": capability.pid1_starttime,
        "readiness_nonce": nonce,
        "monitor_socket_name": monitor_socket_name,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"


def install_trusted_identity(
    capability: Pid1ReaperCapability,
    *,
    payload: bytes | None = None,
) -> int:
    if platform.system() != "Linux" or not hasattr(os, "memfd_create"):
        raise RuntimeError("trusted launcher identity requires Linux memfd support")
    payload = payload or _identity_payload(capability)
    if len(payload) > _MAX_IDENTITY_BYTES:
        raise RuntimeError("trusted launcher identity exceeds its fixed byte budget")
    flags = getattr(os, "MFD_ALLOW_SEALING", 0)
    fd = os.memfd_create(_IDENTITY_NAME, flags)
    try:
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short trusted launcher identity write")
            view = view[written:]
        fcntl.fcntl(fd, _F_ADD_SEALS, _REQUIRED_SEALS)
        os.set_inheritable(fd, True)
    except BaseException:
        os.close(fd)
        raise
    os.environ[PID1_IDENTITY_FD_ENV] = str(fd)
    return fd


def _read_payload(fd: int) -> dict[str, Any]:
    details = os.fstat(fd)
    if not stat.S_ISREG(details.st_mode) or details.st_uid != 0:
        raise ValueError("trusted launcher identity fd is not root-owned regular storage")
    descriptor = os.readlink(f"/proc/self/fd/{fd}")
    if not descriptor.startswith(f"/memfd:{_IDENTITY_NAME}"):
        raise ValueError("trusted launcher identity fd is not the expected memfd")
    if fcntl.fcntl(fd, _F_GET_SEALS) & _REQUIRED_SEALS != _REQUIRED_SEALS:
        raise ValueError("trusted launcher identity memfd is not fully sealed")
    raw = os.pread(fd, _MAX_IDENTITY_BYTES + 1, 0)
    if not raw or len(raw) > _MAX_IDENTITY_BYTES:
        raise ValueError("trusted launcher identity has an invalid byte length")
    decoded = json.loads(raw)
    if not isinstance(decoded, dict) or set(decoded) != _REQUIRED_KEYS:
        raise ValueError("trusted launcher identity shape mismatch")
    return decoded


def _positive_plain_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _nonnegative_plain_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _launcher_capability(payload: dict[str, Any], fd: int) -> Pid1ReaperCapability | None:
    nonce = payload["readiness_nonce"]
    monitor_name = payload["monitor_socket_name"]
    header_invalid = (
        not _positive_plain_int(payload["schema_version"])
        or payload["schema_version"] != _SCHEMA_VERSION
        or payload["ready"] is not True
        or not isinstance(payload["pid1_comm"], str)
        or not isinstance(nonce, str)
        or len(nonce) != _READINESS_NONCE_LENGTH
        or any(character not in "0123456789abcdef" for character in nonce)
        or monitor_name != identity_monitor.socket_name(nonce)
    )
    integer_keys = ("inode", "mode", "pid_namespace_inode")
    integers_valid = all(_positive_plain_int(payload[key]) for key in integer_keys)
    device_valid = _nonnegative_plain_int(payload["device"])
    starttime_valid = _nonnegative_plain_int(payload["pid1_starttime"])
    uid = payload["uid"]
    uid_valid = isinstance(uid, int) and not isinstance(uid, bool) and uid >= 0
    path = payload["executable_path"]
    executable = _executable_identity(Path(path)) if isinstance(path, str) else None
    current_namespace_valid = payload["pid_namespace_inode"] == pid_namespace_inode()
    current_starttime_valid = payload["pid1_starttime"] == pid1_starttime()
    if executable is None:
        return None
    expected_executable = (
        executable.path,
        executable.device,
        executable.inode,
        executable.mode,
        executable.uid,
    )
    supplied_executable = (
        payload["executable_path"],
        payload["device"],
        payload["inode"],
        payload["mode"],
        payload["uid"],
    )
    if not (
        not header_invalid
        and integers_valid
        and device_valid
        and starttime_valid
        and uid_valid
        and current_namespace_valid
        and current_starttime_valid
        and supplied_executable == expected_executable
    ):
        return None
    return Pid1ReaperCapability(
        required=True,
        ready=True,
        pid1_comm=str(payload["pid1_comm"]),
        matched_reaper=executable.name,
        executable_path=executable.path,
        device=executable.device,
        inode=executable.inode,
        mode=executable.mode,
        uid=executable.uid,
        pid_namespace_inode=payload["pid_namespace_inode"],
        pid1_starttime=payload["pid1_starttime"],
        source="trusted-launcher",
        identity_fd=fd,
        readiness_nonce=nonce,
        monitor_socket_name=monitor_name,
    )


def detect_launcher_identity() -> Pid1ReaperCapability:
    raw_fd = os.environ.get(PID1_IDENTITY_FD_ENV)
    fd: int | None = None
    try:
        fd = int(raw_fd) if raw_fd is not None and raw_fd.isdecimal() else -1
        payload = _read_payload(fd)
        sealed = _launcher_capability(payload, fd)
        if sealed is None or sealed.monitor_socket_name is None:
            raise ValueError("sealed launcher identity is invalid")
        monitored_payload = json.loads(identity_monitor.query(sealed.monitor_socket_name))
        monitored = _launcher_capability(monitored_payload, fd)
        capability = (
            monitored if monitored is not None and monitored.identity == sealed.identity else None
        )
    except (OSError, OverflowError, ValueError, TypeError, UnicodeError, KeyError):
        capability = None
    return capability if capability is not None else _unavailable(identity_fd=fd)


def _drop_privileges(uid: int, gid: int) -> None:
    if uid <= 0 or gid <= 0:
        raise ValueError("trusted launcher target uid/gid must be non-root")
    if os.geteuid() != 0:
        raise PermissionError("trusted launcher must start as root")
    os.setgroups([])
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.setresgid(gid, gid, gid) != 0 or libc.setresuid(uid, uid, uid) != 0:
        raise OSError(ctypes.get_errno(), "trusted launcher privilege drop failed")
    if os.geteuid() != uid or os.getegid() != gid:
        raise PermissionError("trusted launcher privilege drop did not take effect")
    if not apply_no_new_privs():
        raise PermissionError("trusted launcher could not enable no_new_privs")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Launch a service with a sealed PID1 reaper identity"
    )
    parser.add_argument("--uid", type=int, required=True)
    parser.add_argument("--gid", type=int, required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    command = list(args.command)
    if command and command[0] == "--":
        command.pop(0)
    if not command:
        parser.error("a target command is required after --")
    os.environ.pop(PID1_IDENTITY_FD_ENV, None)
    try:
        if os.geteuid() != 0:
            raise PermissionError("trusted launcher must start as root")
        identity = detect_pid1_reaper()
        nonce = secrets.token_hex(16)
        monitor_name = identity_monitor.socket_name(nonce)
        payload = _identity_payload(
            identity,
            readiness_nonce=nonce,
            monitor_name=monitor_name,
        )
        identity_fd = install_trusted_identity(identity, payload=payload)
        identity_monitor.start_monitor(
            identity,
            payload,
            monitor_name,
            allowed_uid=args.uid,
            identity_fd=identity_fd,
        )
        _drop_privileges(args.uid, args.gid)
        os.execvpe(command[0], command, os.environ)
    except (OSError, RuntimeError, ValueError) as error:
        print(f"renderer launcher unavailable: {type(error).__name__}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
