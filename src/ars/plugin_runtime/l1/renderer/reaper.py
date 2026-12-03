from __future__ import annotations

import hashlib
import os
import platform
import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

KNOWN_PID1_REAPERS = frozenset(
    {
        "catatonit",
        "docker-init",
        "dumb-init",
        "init",
        "runit",
        "runsvdir",
        "s6-svscan",
        "systemd",
        "tini",
    }
)
TRUSTED_PID1_DIRECTORIES = frozenset(
    {
        "/bin",
        "/sbin",
        "/usr/bin",
        "/usr/sbin",
        "/usr/lib/systemd",
        "/dev",
        "/command",
    }
)
PID1_IDENTITY_FD_ENV = "ARS_L1_RENDERER_PID1_IDENTITY_FD"
_PID1_STARTTIME_FIELD_INDEX = 19


@dataclass(frozen=True, slots=True)
class Pid1ReaperCapability:
    required: bool
    ready: bool
    pid1_comm: str
    matched_reaper: str | None
    executable_path: str | None = None
    device: int | None = None
    inode: int | None = None
    mode: int | None = None
    uid: int | None = None
    pid_namespace_inode: int | None = None
    pid1_starttime: int | None = None
    source: str | None = None
    identity_fd: int | None = None
    readiness_nonce: str | None = None
    monitor_socket_name: str | None = None

    @property
    def executable_identity(self) -> tuple[str, int, int, int, int, int, int] | None:
        if (
            not self.ready
            or self.executable_path is None
            or self.device is None
            or self.inode is None
            or self.mode is None
            or self.uid is None
            or self.pid_namespace_inode is None
            or self.pid1_starttime is None
        ):
            return None
        return (
            self.executable_path,
            self.device,
            self.inode,
            self.mode,
            self.uid,
            self.pid_namespace_inode,
            self.pid1_starttime,
        )

    @property
    def identity(self) -> tuple[str, int, int, int, int, int, int, str] | None:
        executable = self.executable_identity
        if executable is None or self.readiness_nonce is None:
            return None
        return (*executable, self.readiness_nonce)

    def as_dict(self) -> dict[str, object]:
        return {
            "required": self.required,
            "ready": self.ready,
            "pid1_comm": self.pid1_comm,
            "matched_reaper": self.matched_reaper,
            "executable_path": self.executable_path,
            "device": self.device,
            "inode": self.inode,
            "mode": self.mode,
            "uid": self.uid,
            "pid_namespace_inode": self.pid_namespace_inode,
            "pid1_starttime": self.pid1_starttime,
            "source": self.source,
            "readiness_nonce": self.readiness_nonce,
        }


@dataclass(frozen=True, slots=True)
class _Pid1Identity:
    comm: str
    argv0: str
    executable: Path | None


@dataclass(frozen=True, slots=True)
class _ExecutableIdentity:
    name: str
    path: str
    device: int
    inode: int
    mode: int
    uid: int


def pid_namespace_inode() -> int | None:
    try:
        return Path("/proc/self/ns/pid").stat().st_ino
    except OSError:
        return None


def pid1_starttime() -> int | None:
    try:
        value = Path("/proc/1/stat").read_text()
    except (OSError, UnicodeError):
        return None
    fields = value.rsplit(")", 1)[-1].strip().split()
    if len(fields) <= _PID1_STARTTIME_FIELD_INDEX:
        return None
    try:
        return int(fields[_PID1_STARTTIME_FIELD_INDEX])
    except ValueError:
        return None


def _direct_readiness_nonce(
    executable: _ExecutableIdentity,
    namespace_inode: int,
    starttime: int,
) -> str:
    fields = (
        executable.path,
        executable.device,
        executable.inode,
        executable.mode,
        executable.uid,
        namespace_inode,
        starttime,
    )
    return hashlib.sha256(":".join(map(str, fields)).encode("ascii")).hexdigest()


def known_pid1_reaper(comm: str, argv0: str) -> str | None:
    """Retain mutable diagnostics without granting trust from them."""
    comm_name = comm.strip().lower()
    if comm_name in KNOWN_PID1_REAPERS:
        return comm_name
    executable = Path(argv0).name.lower()
    if executable in KNOWN_PID1_REAPERS:
        return executable
    return None


def _read_pid1_identity() -> _Pid1Identity:
    try:
        comm = Path("/proc/1/comm").read_text().strip()
    except (OSError, UnicodeError):
        comm = ""
    try:
        raw = Path("/proc/1/cmdline").read_bytes()
    except OSError:
        raw = b""
    argv0 = raw.split(b"\0", 1)[0].decode("utf-8", errors="replace")
    try:
        executable = Path("/proc/1/exe").resolve(strict=True)
    except (OSError, RuntimeError):
        executable = None
    return _Pid1Identity(comm=comm, argv0=argv0, executable=executable)


def _executable_identity(path: Path | None) -> _ExecutableIdentity | None:
    if path is None or " (deleted)" in str(path):
        return None
    name = path.name.lower()
    if name not in KNOWN_PID1_REAPERS or path.parent.as_posix() not in TRUSTED_PID1_DIRECTORIES:
        return None
    try:
        details = path.stat()
    except OSError:
        return None
    if (
        not stat.S_ISREG(details.st_mode)
        or details.st_uid != 0
        or details.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
    ):
        return None
    return _ExecutableIdentity(
        name=name,
        path=str(path),
        device=details.st_dev,
        inode=details.st_ino,
        mode=details.st_mode,
        uid=details.st_uid,
    )


def detect_pid1_reaper() -> Pid1ReaperCapability:
    required = platform.system() == "Linux"
    if not required:
        return Pid1ReaperCapability(
            required=False,
            ready=True,
            pid1_comm="",
            matched_reaper=None,
        )
    if os.environ.get(PID1_IDENTITY_FD_ENV) is not None:
        from .launcher import detect_launcher_identity  # noqa: PLC0415

        return detect_launcher_identity()
    identity = _read_pid1_identity()
    executable = _executable_identity(identity.executable)
    namespace_inode = pid_namespace_inode()
    starttime = pid1_starttime()
    ready = executable is not None and namespace_inode is not None and starttime is not None
    readiness_nonce = (
        _direct_readiness_nonce(executable, namespace_inode, starttime)
        if executable is not None and namespace_inode is not None and starttime is not None
        else None
    )
    return Pid1ReaperCapability(
        required=True,
        ready=ready,
        pid1_comm=identity.comm,
        matched_reaper=executable.name if executable is not None else None,
        executable_path=executable.path if executable is not None else None,
        device=executable.device if executable is not None else None,
        inode=executable.inode if executable is not None else None,
        mode=executable.mode if executable is not None else None,
        uid=executable.uid if executable is not None else None,
        pid_namespace_inode=namespace_inode,
        pid1_starttime=starttime,
        source="proc" if ready else None,
        readiness_nonce=readiness_nonce,
    )


def verify_pid1_reaper_identity(
    cached: Pid1ReaperCapability,
    detector: Callable[[], Pid1ReaperCapability] | None = None,
) -> bool:
    """Revalidate the cached immutable executable identity before every spawn."""
    if not cached.ready or cached.identity is None:
        return False
    current = detector() if detector is not None else detect_pid1_reaper()
    return current.ready and current.identity == cached.identity
