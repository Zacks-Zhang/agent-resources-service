from __future__ import annotations

import asyncio
import os
import struct

SENTINEL_EXEC_FAILED = -(2**31)
_STATUS_BYTES = 4

SENTINEL_PROGRAM = r"""
import argparse
import ctypes
import os
import signal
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
    write_all(args.startup_report_fd, struct.pack("!i", keeper_pid))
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


async def _read_startup_bytes(fd: int, size: int, deadline: float) -> bytes:
    loop = asyncio.get_running_loop()
    complete = loop.create_future()
    payload = bytearray()
    os.set_blocking(fd, False)

    def readable() -> None:
        if complete.done():
            return
        try:
            chunk = os.read(fd, size - len(payload))
        except BlockingIOError:
            return
        except OSError as error:
            complete.set_exception(error)
            return
        if not chunk:
            complete.set_exception(OSError("renderer sentinel closed its startup report"))
            return
        payload.extend(chunk)
        if len(payload) == size:
            complete.set_result(bytes(payload))

    loop.add_reader(fd, readable)
    try:
        remaining = deadline - loop.time()
        if remaining <= 0:
            raise TimeoutError("renderer startup exceeded its deadline")
        return await asyncio.wait_for(complete, remaining)
    finally:
        loop.remove_reader(fd)


async def read_keeper_pid(fd: int, deadline: float) -> int:
    payload = await _read_startup_bytes(fd, _STATUS_BYTES, deadline)
    keeper_pid = struct.unpack("!i", payload)[0]
    if keeper_pid <= 1:
        raise OSError("renderer sentinel reported an invalid keeper")
    return keeper_pid


async def read_worker_started(fd: int, deadline: float) -> None:
    marker = await _read_startup_bytes(fd, 1, deadline)
    if marker != b"W":
        raise OSError("renderer sentinel did not start its worker")
