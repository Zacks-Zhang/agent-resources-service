from __future__ import annotations

import asyncio
import contextlib
import os
import select
import signal
import struct
import sys
from dataclasses import dataclass, field

SENTINEL_PROGRAM = r"""
import argparse
import os
import signal
import struct

SENTINEL_EXEC_FAILED = -(2**31)
parser = argparse.ArgumentParser()
parser.add_argument("--status-fd", type=int, required=True)
parser.add_argument("--presence-fd", type=int, required=True)
parser.add_argument("command", nargs=argparse.REMAINDER)
args = parser.parse_args()
command = args.command[1:] if args.command and args.command[0] == "--" else args.command
if not command:
    raise SystemExit(2)
try:
    exec_read, exec_write = os.pipe2(os.O_CLOEXEC)
except AttributeError:
    exec_read, exec_write = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(exec_read)
    os.close(args.status_fd)
    os.set_inheritable(args.presence_fd, True)
    try:
        os.execvpe(command[0], command, os.environ.copy())
    except BaseException:
        os.write(exec_write, b"E")
        os._exit(127)
os.close(exec_write)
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

GROUP_WAIT_SECONDS = 1.0
_STATUS_BYTES = 4
SENTINEL_EXEC_FAILED = -(2**31)


class ProcessGroupCleanupError(RuntimeError):
    pass


@dataclass(slots=True)
class ProcessGroupSentinel:
    sentinel_pid: int
    presence_fd: int
    pidfd: int | None
    signal_sent: bool = field(default=False, init=False)
    closed: bool = field(default=False, init=False)

    def sentinel_is_live(self) -> bool:
        if self.pidfd is not None:
            poller = select.poll()
            poller.register(self.pidfd, select.POLLIN | select.POLLHUP | select.POLLERR)
            return not poller.poll(0)
        if _presence_closed_now(self.presence_fd):
            return False
        try:
            os.kill(self.sentinel_pid, 0)
        except (ProcessLookupError, PermissionError):
            return False
        return True

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        for descriptor in (self.pidfd, self.presence_fd):
            if descriptor is not None and descriptor >= 0:
                with contextlib.suppress(OSError):
                    os.close(descriptor)


def bind_process_group(
    process: asyncio.subprocess.Process,
    presence_fd: int,
) -> ProcessGroupSentinel:
    try:
        os.set_blocking(presence_fd, False)
        pidfd = os.pidfd_open(process.pid) if hasattr(os, "pidfd_open") else None
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(presence_fd)
        raise
    return ProcessGroupSentinel(process.pid, presence_fd, pidfd)


def _close_on_exec_pipe() -> tuple[int, int]:
    pipe2 = getattr(os, "pipe2", None)
    if pipe2 is None:
        return os.pipe()
    return pipe2(os.O_CLOEXEC)


async def spawn_owned_worker(
    command: tuple[str, ...],
    environment: dict[str, str],
    identity_fd: int | None,
) -> tuple[asyncio.subprocess.Process, ProcessGroupSentinel, int]:
    status_read = status_write = presence_read = presence_write = None
    process: asyncio.subprocess.Process | None = None
    try:
        status_read, status_write = _close_on_exec_pipe()
        presence_read, presence_write = _close_on_exec_pipe()
        inherited = [status_write, presence_write]
        if identity_fd is not None:
            inherited.append(identity_fd)
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            "-I",
            "-c",
            SENTINEL_PROGRAM,
            "--status-fd",
            str(status_write),
            "--presence-fd",
            str(presence_write),
            "--",
            *command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
            close_fds=True,
            cwd="/",
            env=environment,
            pass_fds=tuple(sorted(set(inherited))),
        )
        os.close(status_write)
        status_write = None
        os.close(presence_write)
        presence_write = None
        owner = bind_process_group(process, presence_read)
        presence_read = None
        return process, owner, status_read
    except BaseException:
        for descriptor in (status_read, status_write, presence_read, presence_write):
            if descriptor is not None:
                with contextlib.suppress(OSError):
                    os.close(descriptor)
        if process is not None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            with contextlib.suppress(ChildProcessError):
                await process.wait()
        raise


def _presence_closed_now(fd: int) -> bool:
    try:
        return os.read(fd, 1) == b""
    except BlockingIOError:
        return False
    except OSError as error:
        raise ProcessGroupCleanupError("process-group presence pipe failed") from error


def kill_owned_process_group(owner: ProcessGroupSentinel) -> None:
    if owner.signal_sent:
        return
    if not owner.sentinel_is_live():
        raise ProcessGroupCleanupError("process-group sentinel disappeared before cleanup")
    try:
        os.killpg(owner.sentinel_pid, signal.SIGKILL)
    except OSError as error:
        raise ProcessGroupCleanupError("renderer process group could not be killed") from error
    owner.signal_sent = True


async def _wait_presence_closed(fd: int, timeout_seconds: float) -> bool:
    loop = asyncio.get_running_loop()
    complete = loop.create_future()

    def readable() -> None:
        try:
            chunk = os.read(fd, 1)
            if chunk == b"":
                complete.set_result(True)
            else:
                complete.set_exception(
                    ProcessGroupCleanupError("process-group presence pipe carried data")
                )
        except OSError:
            complete.set_exception(ProcessGroupCleanupError("process-group presence pipe failed"))

    loop.add_reader(fd, readable)
    try:
        return bool(await asyncio.wait_for(complete, timeout_seconds))
    except TimeoutError:
        return False
    finally:
        loop.remove_reader(fd)


async def wait_process_group_gone(
    owner: ProcessGroupSentinel,
    *,
    timeout_seconds: float = GROUP_WAIT_SECONDS,
) -> bool:
    return await _wait_presence_closed(owner.presence_fd, timeout_seconds)


async def read_worker_exit(status_fd: int) -> int:
    loop = asyncio.get_running_loop()
    complete = loop.create_future()
    payload = bytearray()
    os.set_blocking(status_fd, False)

    def readable() -> None:
        try:
            chunk = os.read(status_fd, _STATUS_BYTES + 1 - len(payload))
        except OSError:
            complete.set_exception(ProcessGroupCleanupError("worker status pipe failed"))
            return
        if not chunk:
            complete.set_exception(
                ProcessGroupCleanupError("worker status pipe closed without a status")
            )
            return
        payload.extend(chunk)
        if len(payload) > _STATUS_BYTES:
            complete.set_exception(
                ProcessGroupCleanupError("worker status pipe contained trailing data")
            )
        elif len(payload) == _STATUS_BYTES:
            complete.set_result(struct.unpack("!i", payload)[0])

    loop.add_reader(status_fd, readable)
    try:
        return int(await complete)
    finally:
        loop.remove_reader(status_fd)


async def settle_exchange(
    process: asyncio.subprocess.Process,
    owner: ProcessGroupSentinel,
    exchange: asyncio.Task[object],
    timeout_seconds: float,
) -> None:
    try:
        kill_error: Exception | None = None
        try:
            kill_owned_process_group(owner)
        except Exception as error:
            kill_error = error
            if owner.sentinel_is_live():
                with contextlib.suppress(ProcessLookupError):
                    process.kill()
        with contextlib.suppress(ChildProcessError):
            await process.wait()
        if kill_error is not None:
            exchange.cancel()
            await asyncio.gather(exchange, return_exceptions=True)
            raise kill_error
        try:
            await asyncio.wait_for(asyncio.shield(exchange), timeout_seconds)
        except (TimeoutError, asyncio.CancelledError):
            exchange.cancel()
            await asyncio.gather(exchange, return_exceptions=True)
        except Exception:
            pass
        if not await wait_process_group_gone(owner):
            raise ProcessGroupCleanupError("process group did not terminate")
    finally:
        owner.close()


async def reap_process(
    process: asyncio.subprocess.Process,
    owner: ProcessGroupSentinel,
) -> None:
    try:
        kill_error: Exception | None = None
        try:
            kill_owned_process_group(owner)
        except Exception as error:
            kill_error = error
            if owner.sentinel_is_live():
                with contextlib.suppress(ProcessLookupError):
                    process.kill()
        with contextlib.suppress(ChildProcessError):
            await process.wait()
        if kill_error is not None:
            raise kill_error
        if not await wait_process_group_gone(owner):
            raise ProcessGroupCleanupError("process group did not terminate")
    finally:
        owner.close()
