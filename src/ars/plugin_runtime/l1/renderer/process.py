from __future__ import annotations

import asyncio
import contextlib
import errno
import os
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
GROUP_POLL_SECONDS = 0.01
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
        if sys.platform.startswith("linux"):
            pidfd = _open_pidfd(process.pid)
        else:
            pidfd = None
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(presence_fd)
        raise
    return ProcessGroupSentinel(process.pid, presence_fd, pidfd)


def _open_pidfd(pid: int) -> int:
    pidfd_open = getattr(os, "pidfd_open", None)
    if pidfd_open is None:
        raise OSError(errno.ENOTSUP, "Linux renderer requires pidfd support")
    return int(pidfd_open(pid))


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


def kill_owned_process_group(owner: ProcessGroupSentinel) -> None:
    if owner.signal_sent:
        return
    if owner.closed:
        raise ProcessGroupCleanupError("process-group owner closed before cleanup")
    if sys.platform.startswith("linux") and owner.pidfd is None:
        raise ProcessGroupCleanupError("Linux process-group owner is not pidfd-bound")
    try:
        os.killpg(owner.sentinel_pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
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


async def _wait_linux_process_group_gone(pgid: int, timeout_seconds: float) -> bool:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + max(0.0, timeout_seconds)
    while True:
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return True
        except OSError as error:
            raise ProcessGroupCleanupError("process group could not be inspected") from error
        remaining = deadline - loop.time()
        if remaining <= 0:
            return False
        await asyncio.sleep(min(GROUP_POLL_SECONDS, remaining))


async def wait_process_group_gone(
    owner: ProcessGroupSentinel,
    *,
    timeout_seconds: float = GROUP_WAIT_SECONDS,
) -> bool:
    if sys.platform.startswith("linux"):
        if owner.pidfd is None:
            raise ProcessGroupCleanupError("Linux process-group owner is not pidfd-bound")
        if not await _wait_linux_process_group_gone(owner.sentinel_pid, timeout_seconds):
            return False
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
            with contextlib.suppress(ProcessLookupError):
                process.kill()
        with contextlib.suppress(ChildProcessError):
            await process.wait()
        if kill_error is not None:
            exchange.cancel()
            await asyncio.gather(exchange, return_exceptions=True)
        else:
            try:
                await asyncio.wait_for(asyncio.shield(exchange), timeout_seconds)
            except (TimeoutError, asyncio.CancelledError):
                exchange.cancel()
                await asyncio.gather(exchange, return_exceptions=True)
            except Exception:
                pass
        group_gone = await wait_process_group_gone(owner)
        if kill_error is not None:
            if not group_gone:
                raise ProcessGroupCleanupError(
                    "process group survived a failed cleanup attempt"
                ) from kill_error
            raise kill_error
        if not group_gone:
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
            with contextlib.suppress(ProcessLookupError):
                process.kill()
        with contextlib.suppress(ChildProcessError):
            await process.wait()
        group_gone = await wait_process_group_gone(owner)
        if kill_error is not None:
            if not group_gone:
                raise ProcessGroupCleanupError(
                    "process group survived a failed cleanup attempt"
                ) from kill_error
            raise kill_error
        if not group_gone:
            raise ProcessGroupCleanupError("process group did not terminate")
    finally:
        owner.close()
