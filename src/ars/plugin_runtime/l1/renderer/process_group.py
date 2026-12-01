from __future__ import annotations

import asyncio
import contextlib
import errno
import os
import select
import signal
import sys
from dataclasses import dataclass, field

GROUP_WAIT_SECONDS = 1.0
GROUP_POLL_SECONDS = 0.01
PROCESS_WAIT_SECONDS = 1.0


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
    keeper_pid: int | None = None,
) -> ProcessGroupSentinel:
    try:
        os.set_blocking(presence_fd, False)
        if sys.platform.startswith("linux"):
            pidfd = _open_pidfd(process.pid)
            try:
                keeper_pidfd = None if keeper_pid is None else _open_pidfd(keeper_pid)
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
        keeper_pid=-1 if keeper_pid is None else keeper_pid,
        keeper_pidfd=keeper_pidfd,
    )


def bind_keeper_process_group(owner: ProcessGroupSentinel, keeper_pid: int) -> None:
    if sys.platform.startswith("linux"):
        if owner.pidfd is None:
            raise ProcessGroupCleanupError("Linux process-group leader is not pidfd-bound")
        owner.keeper_pidfd = _open_pidfd(keeper_pid)
    owner.keeper_pid = keeper_pid


def _open_pidfd(pid: int) -> int:
    pidfd_open = getattr(os, "pidfd_open", None)
    if pidfd_open is None:
        raise OSError(errno.ENOTSUP, "Linux renderer requires pidfd support")
    return int(pidfd_open(pid))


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
    leader_live = owner.pidfd is not None and _pidfd_is_live(owner.pidfd)
    keeper_live = owner.keeper_pidfd is not None and _pidfd_is_live(owner.keeper_pidfd)
    if leader_live or keeper_live:
        return True
    if _presence_closed_now(owner.presence_fd):
        return False
    owner.group_identity_unknown = True
    raise ProcessGroupCleanupError("process-group leader and keeper disappeared")


def kill_owned_process_group(owner: ProcessGroupSentinel) -> None:
    if owner.signal_sent:
        return
    if owner.closed:
        raise ProcessGroupCleanupError("process-group owner closed before cleanup")
    if sys.platform.startswith("linux") and owner.pidfd is None:
        raise ProcessGroupCleanupError("Linux process-group leader is not pidfd-bound")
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
        if owner.pidfd is None:
            raise ProcessGroupCleanupError("Linux process-group leader is not pidfd-bound")
        if not await _wait_linux_process_group_gone(owner.sentinel_pid, timeout_seconds):
            return False
    return await _wait_presence_closed(owner.presence_fd, timeout_seconds)


def _close_process_transport(process: asyncio.subprocess.Process) -> None:
    transport = getattr(process, "_transport", None)
    if transport is not None:
        with contextlib.suppress(Exception):
            transport.close()


async def wait_process_reaped(
    process: asyncio.subprocess.Process,
    timeout_seconds: float = PROCESS_WAIT_SECONDS,
) -> None:
    try:
        await asyncio.wait_for(process.wait(), timeout_seconds)
    except ChildProcessError:
        return
    except TimeoutError:
        _close_process_transport(process)
        with contextlib.suppress(ProcessLookupError):
            process.kill()
        try:
            await asyncio.wait_for(process.wait(), timeout_seconds)
        except ChildProcessError:
            return
        except TimeoutError as error:
            raise ProcessGroupCleanupError("renderer sentinel could not be reaped") from error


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
        _close_process_transport(process)
        exchange.cancel()
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(
                asyncio.gather(exchange, return_exceptions=True),
                timeout_seconds,
            )
        await wait_process_reaped(process, timeout_seconds)
        group_gone = await wait_process_group_gone(
            owner,
            timeout_seconds=timeout_seconds,
        )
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
    timeout_seconds: float = PROCESS_WAIT_SECONDS,
) -> None:
    try:
        kill_error: Exception | None = None
        try:
            kill_owned_process_group(owner)
        except Exception as error:
            kill_error = error
            with contextlib.suppress(ProcessLookupError):
                process.kill()
        _close_process_transport(process)
        await wait_process_reaped(process, timeout_seconds)
        group_gone = await wait_process_group_gone(
            owner,
            timeout_seconds=timeout_seconds,
        )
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
