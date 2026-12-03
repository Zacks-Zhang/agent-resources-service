from __future__ import annotations

import asyncio
import contextlib
import os
import socket
import struct
import sys
from array import array
from dataclasses import dataclass

from .process_group import _send_pidfd_signal

SENTINEL_EXEC_FAILED = -(2**31)
_STATUS_BYTES = 4
_STARTUP_ANCILLARY_BYTES = socket.CMSG_SPACE(4 * array("i").itemsize)
_STARTUP_RECV_FLAGS = getattr(socket, "MSG_CMSG_CLOEXEC", 0)

SENTINEL_PROGRAM = r"""
import array
import argparse
import ctypes
import os
import signal
import socket
import struct
import sys

SENTINEL_EXEC_FAILED = -(2**31)
CLONE_NEWNS = 0x00020000
CLONE_NEWUSER = 0x10000000
CLONE_NEWPID = 0x20000000
MS_PRIVATE = 1 << 18
MS_REC = 1 << 14
EXECUTION_NAMESPACE_FD_ENV = "ARS_L1_RENDERER_EXECUTION_NAMESPACE_FD"

parser = argparse.ArgumentParser()
parser.add_argument("--status-fd", type=int, required=True)
parser.add_argument("--presence-fd", type=int, required=True)
parser.add_argument("--authorization-fd", type=int, required=True)
parser.add_argument("--startup-report-fd", type=int, required=True)
parser.add_argument("command", nargs=argparse.REMAINDER)
args = parser.parse_args()
command = args.command[1:] if args.command and args.command[0] == "--" else args.command
if not command:
    raise SystemExit(2)


def close_fd(descriptor):
    try:
        os.close(descriptor)
    except OSError:
        pass


def write_all(descriptor, payload):
    view = memoryview(payload)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            raise OSError()
        view = view[written:]


def send_keeper_report(descriptor, keeper_pid):
    keeper_pidfd = None
    report_socket = None
    try:
        ancillary = []
        if sys.platform.startswith('linux'):
            pidfd_open = getattr(os, 'pidfd_open', None)
            if pidfd_open is None:
                raise OSError('Linux renderer requires pidfd support')
            keeper_pidfd = pidfd_open(keeper_pid)
            ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [keeper_pidfd]))]
        report_socket = socket.socket(fileno=descriptor)
        sent = report_socket.sendmsg([struct.pack('!i', keeper_pid)], ancillary)
        if sent != 4:
            raise OSError('renderer sentinel startup report was incomplete')
    finally:
        if report_socket is not None:
            report_socket.detach()
        if keeper_pidfd is not None:
            close_fd(keeper_pidfd)


def make_pipe():
    try:
        return os.pipe2(os.O_CLOEXEC)
    except AttributeError:
        return os.pipe()


def unshare(flags):
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(flags) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def write_map(path, value):
    descriptor = os.open(path, os.O_WRONLY | os.O_CLOEXEC)
    try:
        write_all(descriptor, value.encode("ascii"))
    finally:
        close_fd(descriptor)


def enter_execution_namespaces():
    if not sys.platform.startswith("linux"):
        return
    host_uid = os.geteuid()
    host_gid = os.getegid()
    unshare(CLONE_NEWUSER)
    write_map("/proc/self/uid_map", f"0 {host_uid} 1\n")
    write_map("/proc/self/setgroups", "deny")
    write_map("/proc/self/gid_map", f"0 {host_gid} 1\n")
    unshare(CLONE_NEWNS)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(None, b"/", None, MS_REC | MS_PRIVATE, None) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    unshare(CLONE_NEWPID)


enter_execution_namespaces()
control_read, control_write = make_pipe()
keeper_pid = os.fork()
if keeper_pid == 0:
    close_fd(control_write)
    close_fd(args.authorization_fd)
    try:
        authorized = os.read(control_read, 1)
    finally:
        close_fd(control_read)
    if authorized != b"A":
        os._exit(3)
    exec_read, exec_write = make_pipe()
    namespace_fd = None
    if sys.platform.startswith("linux"):
        namespace_fd = os.open("/proc/self/ns/pid", os.O_RDONLY | os.O_CLOEXEC)
        os.set_inheritable(namespace_fd, True)
    worker_pid = os.fork()
    if worker_pid == 0:
        close_fd(exec_read)
        close_fd(args.status_fd)
        close_fd(args.startup_report_fd)
        os.set_inheritable(args.presence_fd, True)
        environment = os.environ.copy()
        if namespace_fd is not None:
            environment[EXECUTION_NAMESPACE_FD_ENV] = str(namespace_fd)
        try:
            os.execvpe(command[0], command, environment)
        except BaseException:
            write_all(exec_write, b"E")
            os._exit(127)
    close_fd(exec_write)
    if namespace_fd is not None:
        close_fd(namespace_fd)
    try:
        write_all(args.startup_report_fd, b"W")
    except OSError:
        os.kill(worker_pid, signal.SIGKILL)
        os.waitpid(worker_pid, 0)
        os._exit(3)
    close_fd(args.startup_report_fd)
    while True:
        try:
            _, raw_status = os.waitpid(worker_pid, 0)
            break
        except InterruptedError:
            continue
    for descriptor in (0, 1, 2):
        close_fd(descriptor)
    status = os.waitstatus_to_exitcode(raw_status)
    try:
        if os.read(exec_read, 2):
            status = SENTINEL_EXEC_FAILED
    except OSError:
        pass
    finally:
        close_fd(exec_read)
    try:
        write_all(args.status_fd, struct.pack("!i", status))
    except OSError:
        pass
    close_fd(args.status_fd)
    while True:
        signal.pause()

close_fd(control_read)


def stop_keeper():
    try:
        os.kill(keeper_pid, signal.SIGKILL)
    except OSError:
        pass
    try:
        os.waitpid(keeper_pid, 0)
    except OSError:
        pass


try:
    send_keeper_report(args.startup_report_fd, keeper_pid)
    close_fd(args.startup_report_fd)
except OSError:
    close_fd(args.startup_report_fd)
    stop_keeper()
    raise SystemExit(3)
close_fd(args.status_fd)
close_fd(args.presence_fd)
for descriptor in (0, 1, 2):
    close_fd(descriptor)
try:
    authorized = os.read(args.authorization_fd, 1)
finally:
    close_fd(args.authorization_fd)
if authorized != b"A":
    stop_keeper()
    raise SystemExit(3)
try:
    write_all(control_write, b"A")
finally:
    close_fd(control_write)
while True:
    try:
        os.waitpid(keeper_pid, 0)
        break
    except InterruptedError:
        continue
while True:
    signal.pause()
"""


def _authorize_sentinel(fd: int) -> None:
    if os.write(fd, b"A") != 1:
        raise OSError("renderer sentinel authorization write was incomplete")


def _close_on_exec_pipe() -> tuple[int, int]:
    pipe2 = getattr(os, "pipe2", None)
    if pipe2 is None:
        return os.pipe()
    return pipe2(os.O_CLOEXEC)


def _close_pidfds(descriptors: list[int]) -> None:
    for descriptor in descriptors:
        with contextlib.suppress(OSError):
            os.close(descriptor)


def _terminate_invalid_pidfd(descriptors: list[int]) -> None:
    if len(descriptors) != 1:
        return
    with contextlib.suppress(Exception):
        _send_pidfd_signal(descriptors[0])


def _ancillary_pidfds(ancillary: list[tuple[int, int, bytes]]) -> list[int]:
    item_size = array("i").itemsize
    descriptors: list[int] = []
    try:
        for level, kind, payload in ancillary:
            if level != socket.SOL_SOCKET or kind != socket.SCM_RIGHTS:
                raise OSError("renderer startup report carried an unexpected control message")
            if not payload or len(payload) % item_size:
                raise OSError("renderer startup report carried malformed pidfd data")
            values = array("i")
            values.frombytes(payload)
            new_descriptors = [int(value) for value in values]
            for descriptor in new_descriptors:
                with contextlib.suppress(OSError):
                    os.set_inheritable(descriptor, False)
            descriptors.extend(new_descriptors)
        return descriptors
    except BaseException:
        _close_pidfds(descriptors)
        raise


async def _read_startup_frame(
    reader: socket.socket,
    size: int,
    deadline: float,
) -> tuple[bytes, list[tuple[int, int, bytes]]]:
    loop = asyncio.get_running_loop()
    complete = loop.create_future()
    payload = bytearray()
    ancillary: list[tuple[int, int, bytes]] = []
    descriptor = reader.fileno()
    reader.setblocking(False)

    def readable() -> None:
        if complete.done():
            return
        try:
            chunk, received, flags, _ = reader.recvmsg(
                size - len(payload),
                _STARTUP_ANCILLARY_BYTES,
                _STARTUP_RECV_FLAGS,
            )
        except BlockingIOError:
            return
        except OSError as error:
            complete.set_exception(error)
            return
        ancillary.extend(received)
        if flags & getattr(socket, "MSG_CTRUNC", 0):
            complete.set_exception(OSError("renderer startup report control data was truncated"))
            return
        if not chunk:
            complete.set_exception(OSError("renderer sentinel closed its startup report"))
            return
        payload.extend(chunk)
        if len(payload) == size:
            complete.set_result((bytes(payload), ancillary.copy()))

    loop.add_reader(descriptor, readable)
    try:
        remaining = deadline - loop.time()
        if remaining <= 0:
            raise TimeoutError("renderer startup exceeded its deadline")
        return await asyncio.wait_for(complete, remaining)
    except BaseException:
        with contextlib.suppress(OSError):
            _close_pidfds(_ancillary_pidfds(ancillary))
        raise
    finally:
        loop.remove_reader(descriptor)


def _pidfd_target_pid(descriptor: int) -> int:
    with open(f"/proc/self/fdinfo/{descriptor}", encoding="ascii") as stream:
        for line in stream:
            key, separator, value = line.partition(":")
            if separator and key == "Pid":
                return int(value.strip())
    raise OSError("pidfd fdinfo did not report a target PID")


def _validate_received_pidfd(descriptor: int, expected_pid: int) -> None:
    try:
        if descriptor < 0:
            raise OSError("pidfd descriptor is negative")
        os.fstat(descriptor)
        if _pidfd_target_pid(descriptor) != expected_pid:
            raise OSError("pidfd target did not match the startup report")
    except BaseException as error:
        raise OSError("renderer startup report carried an invalid keeper pidfd") from error


@dataclass(frozen=True, slots=True)
class KeeperStartupReport:
    pid: int
    pidfd: int | None


async def read_keeper_report(reader: socket.socket, deadline: float) -> KeeperStartupReport:
    payload, ancillary = await _read_startup_frame(reader, _STATUS_BYTES, deadline)
    descriptors = _ancillary_pidfds(ancillary)
    try:
        keeper_pid = struct.unpack("!i", payload)[0]
        if keeper_pid <= 1:
            raise OSError("renderer sentinel reported an invalid keeper")
        if sys.platform.startswith("linux"):
            if len(descriptors) != 1:
                raise OSError("renderer sentinel did not transfer exactly one keeper pidfd")
            _validate_received_pidfd(descriptors[0], keeper_pid)
            keeper_pidfd = descriptors[0]
        else:
            if descriptors:
                raise OSError("renderer startup report transferred an unexpected pidfd")
            keeper_pidfd = None
        return KeeperStartupReport(keeper_pid, keeper_pidfd)
    except BaseException:
        _terminate_invalid_pidfd(descriptors)
        _close_pidfds(descriptors)
        raise


async def read_worker_started(reader: socket.socket, deadline: float) -> None:
    marker, ancillary = await _read_startup_frame(reader, 1, deadline)
    descriptors = _ancillary_pidfds(ancillary)
    if descriptors:
        _close_pidfds(descriptors)
        raise OSError("renderer worker report transferred an unexpected control descriptor")
    if marker != b"W":
        raise OSError("renderer sentinel did not start its worker")
