from __future__ import annotations

import asyncio
import os
import struct

SENTINEL_EXEC_FAILED = -(2**31)
_STATUS_BYTES = 4

SENTINEL_PROGRAM = r"""
import argparse
import os
import signal
import struct

SENTINEL_EXEC_FAILED = -(2**31)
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
keeper_pid = os.fork()
if keeper_pid == 0:
    for descriptor in (
        args.status_fd,
        args.authorization_fd,
        args.startup_report_fd,
        0,
        1,
        2,
    ):
        try:
            os.close(descriptor)
        except OSError:
            pass
    while True:
        signal.pause()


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
    view = memoryview(struct.pack("!i", keeper_pid))
    while view:
        written = os.write(args.startup_report_fd, view)
        if written <= 0:
            raise OSError()
        view = view[written:]
except OSError:
    try:
        os.close(args.startup_report_fd)
    except OSError:
        pass
    stop_keeper()
    raise SystemExit(3)
try:
    authorized = os.read(args.authorization_fd, 1)
finally:
    os.close(args.authorization_fd)
if authorized != b"A":
    stop_keeper()
    raise SystemExit(3)
try:
    exec_read, exec_write = os.pipe2(os.O_CLOEXEC)
except AttributeError:
    exec_read, exec_write = os.pipe()
try:
    pid = os.fork()
except OSError:
    try:
        os.write(args.startup_report_fd, b"F")
    except OSError:
        pass
    stop_keeper()
    raise SystemExit(3)
if pid == 0:
    os.close(exec_read)
    os.close(args.status_fd)
    os.close(args.startup_report_fd)
    os.set_inheritable(args.presence_fd, True)
    try:
        os.execvpe(command[0], command, os.environ.copy())
    except BaseException:
        os.write(exec_write, b"E")
        os._exit(127)
os.close(exec_write)
try:
    if os.write(args.startup_report_fd, b"W") != 1:
        raise OSError()
except OSError:
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass
    try:
        os.waitpid(pid, 0)
    except OSError:
        pass
    stop_keeper()
    raise SystemExit(3)
try:
    os.close(args.startup_report_fd)
except OSError:
    pass
for descriptor in (0, 1, 2):
    try:
        os.close(descriptor)
    except OSError:
        pass
while True:
    try:
        _, raw_status = os.waitpid(pid, 0)
        break
    except InterruptedError:
        continue
status = os.waitstatus_to_exitcode(raw_status)
try:
    if os.read(exec_read, 2):
        status = SENTINEL_EXEC_FAILED
except OSError:
    pass
finally:
    os.close(exec_read)
try:
    view = memoryview(struct.pack("!i", status))
    while view:
        written = os.write(args.status_fd, view)
        if written <= 0:
            break
        view = view[written:]
except OSError:
    pass
try:
    os.close(args.status_fd)
except OSError:
    pass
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
