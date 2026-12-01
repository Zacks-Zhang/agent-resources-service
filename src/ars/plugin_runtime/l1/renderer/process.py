from __future__ import annotations

import asyncio
import contextlib
import errno
import os
import select
import signal
import struct
import sys
from dataclasses import dataclass, field

from .sentinel import (
    _STATUS_BYTES,
    SENTINEL_PROGRAM,
    _authorize_sentinel,
    _close_on_exec_pipe,
    _read_keeper_pid,
    _read_worker_started,
)

GROUP_WAIT_SECONDS = 1.0
GROUP_POLL_SECONDS = 0.01
AUTHORIZATION_SHUTDOWN_SECONDS = 1.0


def _close_descriptors(*descriptors: int | None) -> None:
    for descriptor in descriptors:
        if descriptor is not None:
            with contextlib.suppress(OSError):
                os.close(descriptor)


class ProcessGroupCleanupError(RuntimeError):
    pass


@dataclass(slots=True)
class ProcessGroupSentinel:
    sentinel_pid: int
    presence_fd: int
    pidfd: int | None
    keeper_pid: int = -1
    keeper_pidfd: int | None = None
    signal_sent: bool = field(default=False, init=False)
    group_known_absent: bool = field(default=False, init=False)
    group_identity_unknown: bool = field(default=False, init=False)
    closed: bool = field(default=False, init=False)

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        for descriptor in (self.pidfd, self.keeper_pidfd, self.presence_fd):
            if descriptor is not None and descriptor >= 0:
                with contextlib.suppress(OSError):
                    os.close(descriptor)


def bind_process_group(
    process: asyncio.subprocess.Process,
    presence_fd: int,
    keeper_pid: int,
) -> ProcessGroupSentinel:
    try:
        os.set_blocking(presence_fd, False)
        if sys.platform.startswith("linux"):
            pidfd = _open_pidfd(process.pid)
            try:
                keeper_pidfd = _open_pidfd(keeper_pid)
            except BaseException:
                os.close(pidfd)
                raise
        else:
            pidfd = None
            keeper_pidfd = None
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(presence_fd)
        raise
    return ProcessGroupSentinel(
        process.pid,
        presence_fd,
        pidfd,
        keeper_pid=keeper_pid,
        keeper_pidfd=keeper_pidfd,
    )


def _open_pidfd(pid: int) -> int:
    pidfd_open = getattr(os, "pidfd_open", None)
    if pidfd_open is None:
        raise OSError(errno.ENOTSUP, "Linux renderer requires pidfd support")
    return int(pidfd_open(pid))


async def spawn_owned_worker(
    command: tuple[str, ...],
    environment: dict[str, str],
    identity_fd: int | None,
) -> tuple[asyncio.subprocess.Process, ProcessGroupSentinel, int]:
    status_read = status_write = presence_read = presence_write = None
    authorization_read = authorization_write = None
    startup_report_read = startup_report_write = None
    process: asyncio.subprocess.Process | None = None
    owner: ProcessGroupSentinel | None = None
    try:
        status_read, status_write = _close_on_exec_pipe()
        presence_read, presence_write = _close_on_exec_pipe()
        authorization_read, authorization_write = _close_on_exec_pipe()
        startup_report_read, startup_report_write = _close_on_exec_pipe()
        inherited = [status_write, presence_write, authorization_read, startup_report_write]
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
            "--authorization-fd",
            str(authorization_read),
            "--startup-report-fd",
            str(startup_report_write),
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
        os.close(authorization_read)
        authorization_read = None
        os.close(startup_report_write)
        startup_report_write = None
        keeper_pid = _read_keeper_pid(startup_report_read)
        presence_owner = presence_read
        presence_read = None
        owner = bind_process_group(process, presence_owner, keeper_pid)
        _authorize_sentinel(authorization_write)
        os.close(authorization_write)
        authorization_write = None
        _read_worker_started(startup_report_read)
        os.close(startup_report_read)
        startup_report_read = None
        return process, owner, status_read
    except BaseException:
        _close_descriptors(
            status_read,
            status_write,
            presence_read,
            presence_write,
            authorization_read,
            authorization_write,
            startup_report_read,
            startup_report_write,
        )
        if process is not None:
            if owner is not None:
                with contextlib.suppress(Exception):
                    await reap_process(process, owner)
            else:
                try:
                    await asyncio.wait_for(process.wait(), AUTHORIZATION_SHUTDOWN_SECONDS)
                except TimeoutError:
                    with contextlib.suppress(ProcessLookupError):
                        process.kill()
                    with contextlib.suppress(ChildProcessError):
                        await process.wait()
            if owner is None:
                with contextlib.suppress(ChildProcessError):
                    await process.wait()
        raise


def _pidfd_is_live(fd: int) -> bool:
    poller = select.poll()
    poller.register(fd, select.POLLIN | select.POLLHUP | select.POLLERR)
    return not poller.poll(0)


def _presence_closed_now(fd: int) -> bool:
    try:
        readable, _, _ = select.select([fd], [], [], 0)
        if not readable:
            return False
        chunk = os.read(fd, 1)
        if chunk == b"":
            return True
        raise ProcessGroupCleanupError("process-group presence pipe carried data")
    except (OSError, ValueError) as error:
        raise ProcessGroupCleanupError("process-group presence pipe failed") from error


def _owned_group_may_exist(owner: ProcessGroupSentinel) -> bool:
    if not sys.platform.startswith("linux"):
        return not _presence_closed_now(owner.presence_fd)
    if owner.keeper_pidfd is not None and _pidfd_is_live(owner.keeper_pidfd):
        return True
    if _presence_closed_now(owner.presence_fd):
        return False
    owner.group_identity_unknown = True
    raise ProcessGroupCleanupError("process-group keeper disappeared while descendants remain")


def kill_owned_process_group(owner: ProcessGroupSentinel) -> None:
    if owner.signal_sent:
        return
    if owner.closed:
        raise ProcessGroupCleanupError("process-group owner closed before cleanup")
    if sys.platform.startswith("linux") and owner.keeper_pidfd is None:
        raise ProcessGroupCleanupError("Linux process-group keeper is not pidfd-bound")
    if not _owned_group_may_exist(owner):
        owner.group_known_absent = True
        return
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
    if owner.group_known_absent:
        return True
    if owner.group_identity_unknown:
        raise ProcessGroupCleanupError("process-group identity is no longer trustworthy")
    if sys.platform.startswith("linux"):
        if owner.keeper_pidfd is None:
            raise ProcessGroupCleanupError("Linux process-group keeper is not pidfd-bound")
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
