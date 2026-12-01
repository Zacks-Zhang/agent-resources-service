from __future__ import annotations

import ctypes
import errno
import platform
import resource
from dataclasses import asdict, dataclass

from .execution_namespace import execution_namespace_ready
from .limits import RendererLimits
from .reaper import detect_pid1_reaper

_PR_SET_NO_NEW_PRIVS = 38
_PR_GET_NO_NEW_PRIVS = 39
_PR_SET_SECCOMP = 22
_SECCOMP_MODE_FILTER = 2
_SECCOMP_RET_ALLOW = 0x7FFF0000
_SECCOMP_RET_ERRNO = 0x00050000
_SECCOMP_RET_KILL_PROCESS = 0x80000000
_CPU_HARD_BACKSTOP_SECONDS = 2


class _SockFilter(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_ushort),
        ("jt", ctypes.c_ubyte),
        ("jf", ctypes.c_ubyte),
        ("k", ctypes.c_uint),
    ]


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.POINTER(_SockFilter))]


@dataclass(frozen=True, slots=True)
class SandboxCapabilities:
    platform: str
    machine: str
    rlimits: bool
    address_space_limit: bool
    cpu_limit: bool
    no_new_privs: bool
    seccomp: bool
    private_tmp: bool
    read_only_root: bool
    network_isolation: bool
    process_isolation: bool
    file_open_after_init_blocked: bool
    pid1_reaper: bool = False

    def as_dict(self) -> dict[str, object]:
        return asdict(self)

    @property
    def production_ready(self) -> bool:
        return all(
            (
                self.rlimits,
                self.address_space_limit,
                self.cpu_limit,
                self.no_new_privs,
                self.seccomp,
                self.pid1_reaper,
            )
        )


def _supports_seccomp() -> bool:
    return platform.system() == "Linux" and platform.machine().lower() in {
        "aarch64",
        "arm64",
        "x86_64",
        "amd64",
    }


def detect_sandbox_capabilities(
    *,
    require_execution_namespace: bool = False,
) -> SandboxCapabilities:
    linux = platform.system() == "Linux"
    execution_ready = execution_namespace_ready()
    host_pid1_ready = detect_pid1_reaper().ready
    pid1_ready = (
        execution_ready
        if require_execution_namespace and linux
        else execution_ready or host_pid1_ready
    )
    seccomp = _supports_seccomp() and hasattr(ctypes, "CDLL")
    return SandboxCapabilities(
        platform=platform.system(),
        machine=platform.machine(),
        rlimits=hasattr(resource, "setrlimit"),
        address_space_limit=linux and hasattr(resource, "RLIMIT_AS"),
        cpu_limit=hasattr(resource, "RLIMIT_CPU"),
        no_new_privs=linux and hasattr(ctypes, "CDLL"),
        seccomp=seccomp,
        private_tmp=False,
        read_only_root=False,
        network_isolation=seccomp,
        process_isolation=seccomp,
        file_open_after_init_blocked=seccomp,
        pid1_reaper=pid1_ready,
    )


def _limit(kind: int, value: int) -> None:
    soft, hard = resource.getrlimit(kind)
    new_hard = value if hard == resource.RLIM_INFINITY else min(value, hard)
    new_soft = new_hard if soft == resource.RLIM_INFINITY else min(soft, new_hard)
    resource.setrlimit(kind, (new_soft, new_hard))


def apply_resource_limits(limits: RendererLimits) -> None:
    _set_cpu_limit(limits.cpu_seconds)
    _limit(resource.RLIMIT_FSIZE, limits.file_bytes)
    _limit(resource.RLIMIT_NOFILE, limits.open_files)
    if platform.system() == "Linux" and hasattr(resource, "RLIMIT_AS"):
        _limit(resource.RLIMIT_AS, limits.address_space_bytes)


def _set_cpu_limit(soft_seconds: int) -> None:
    inherited_soft, inherited_hard = resource.getrlimit(resource.RLIMIT_CPU)
    backstop = min(
        max(soft_seconds + 1, _CPU_HARD_BACKSTOP_SECONDS),
        inherited_hard if inherited_hard != resource.RLIM_INFINITY else soft_seconds + 1,
    )
    soft = (
        min(soft_seconds, inherited_soft)
        if inherited_soft != resource.RLIM_INFINITY
        else soft_seconds
    )
    soft = min(soft, backstop)
    resource.setrlimit(resource.RLIMIT_CPU, (soft, backstop))


def _libc() -> ctypes.CDLL | None:
    if platform.system() != "Linux":
        return None
    return ctypes.CDLL(None, use_errno=True)


def apply_no_new_privs() -> bool:
    libc = _libc()
    if libc is None:
        return False
    result = libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
    if result != 0:
        return False
    return libc.prctl(_PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1


def _syscalls() -> tuple[int, dict[str, int]]:
    machine = platform.machine().lower()
    if machine in {"aarch64", "arm64"}:
        return 0xC00000B7, {
            "clone": 220,
            "clone3": 435,
            "execve": 221,
            "execveat": 281,
            "openat": 56,
            "openat2": 437,
            "socket": 198,
            "connect": 203,
            "bind": 200,
            "listen": 201,
            "accept": 202,
            "accept4": 242,
            "sendto": 206,
            "recvfrom": 207,
            "sendmsg": 211,
            "recvmsg": 212,
        }
    if machine in {"x86_64", "amd64"}:
        return 0xC000003E, {
            "open": 2,
            "clone": 56,
            "fork": 57,
            "vfork": 58,
            "execve": 59,
            "openat": 257,
            "execveat": 322,
            "clone3": 435,
            "openat2": 437,
            "socket": 41,
            "connect": 42,
            "bind": 49,
            "listen": 50,
            "accept": 43,
            "accept4": 288,
            "sendto": 44,
            "recvfrom": 45,
            "sendmsg": 46,
            "recvmsg": 47,
        }
    raise OSError(errno.ENOTSUP, "unsupported seccomp architecture")


def apply_seccomp_filter() -> bool:
    if not _supports_seccomp():
        return False
    libc = _libc()
    if libc is None:
        return False
    audit_arch, blocked = _syscalls()
    instructions = [
        _SockFilter(0x20, 0, 0, 4),
        _SockFilter(0x15, 1, 0, audit_arch),
        _SockFilter(0x06, 0, 0, _SECCOMP_RET_KILL_PROCESS),
        _SockFilter(0x20, 0, 0, 0),
    ]
    for syscall_number in sorted(set(blocked.values())):
        instructions.extend(
            [
                _SockFilter(0x15, 0, 1, syscall_number),
                _SockFilter(0x06, 0, 0, _SECCOMP_RET_ERRNO | errno.EPERM),
            ]
        )
    instructions.append(_SockFilter(0x06, 0, 0, _SECCOMP_RET_ALLOW))
    array = (_SockFilter * len(instructions))(*instructions)
    program = _SockFprog(len(instructions), array)
    return libc.prctl(_PR_SET_SECCOMP, _SECCOMP_MODE_FILTER, ctypes.byref(program), 0, 0) == 0


def initialize_worker_sandbox(
    limits: RendererLimits,
    *,
    require_execution_namespace: bool = False,
) -> SandboxCapabilities:
    capabilities = detect_sandbox_capabilities(
        require_execution_namespace=require_execution_namespace,
    )
    apply_resource_limits(limits)
    no_new_privs = apply_no_new_privs()
    seccomp = apply_seccomp_filter()
    return SandboxCapabilities(
        platform=capabilities.platform,
        machine=capabilities.machine,
        rlimits=capabilities.rlimits,
        address_space_limit=capabilities.address_space_limit,
        cpu_limit=capabilities.cpu_limit,
        no_new_privs=no_new_privs,
        seccomp=seccomp,
        private_tmp=False,
        read_only_root=False,
        network_isolation=seccomp,
        process_isolation=seccomp,
        file_open_after_init_blocked=seccomp,
        pid1_reaper=capabilities.pid1_reaper,
    )
