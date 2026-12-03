from __future__ import annotations

import asyncio
import contextlib
import ctypes
import errno
import os
import platform
import select
import signal
import sys
from dataclasses import dataclass, field

from .namespace_scan import (
    NAMESPACE_SCAN_COMMAND,
    SCAN_ERROR,
    SCAN_GONE,
    SCAN_STILL_PRESENT,
    NamespaceScanner,
    ProcessGroupCleanupError,
)

GROUP_WAIT_SECONDS = 1.0
GROUP_POLL_SECONDS = 0.01
PROCESS_WAIT_SECONDS = 1.0
NAMESPACE_SCAN_STOP_SECONDS = 0.2
_PIDFD_SEND_SIGNAL_SYSCALL = 424


@dataclass(slots=True)
class ProcessGroupSentinel:
    sentinel_pid: int
    presence_fd: int
    pidfd: int | None
    keeper_pid: int = -1
    keeper_pidfd: int | None = None
    execution_namespace_inode: int | None = None
    signal_sent: bool = field(default=False, init=False)
    group_known_absent: bool = field(default=False, init=False)
    namespace_owner_destroyed: bool = field(default=False, init=False)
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
    return ProcessGroupSentinel(
        process.pid,
        presence_fd,
        pidfd,
    )


def bind_keeper_process_group(
    owner: ProcessGroupSentinel,
    keeper_pid: int,
    keeper_pidfd: int | None,
) -> None:
    if sys.platform.startswith("linux"):
        try:
            if owner.pidfd is None:
                raise ProcessGroupCleanupError("Linux process-group leader is not pidfd-bound")
            if keeper_pidfd is None:
                raise ProcessGroupCleanupError("Linux keeper pidfd was not transferred")
            os.fstat(keeper_pidfd)
            if not _pidfd_is_live(owner.pidfd):
                raise OSError(
                    "renderer outer process-group anchor disappeared before keeper binding"
                )
        except BaseException:
            if keeper_pidfd is not None:
                with contextlib.suppress(OSError):
                    os.close(keeper_pidfd)
            raise
    owner.keeper_pidfd = keeper_pidfd
    owner.keeper_pid = keeper_pid


def revoke_keeper_process_group(owner: ProcessGroupSentinel) -> None:
    descriptor = owner.keeper_pidfd
    owner.keeper_pidfd = None
    if descriptor is not None:
        with contextlib.suppress(OSError):
            os.close(descriptor)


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


def _linux_anchors_live(owner: ProcessGroupSentinel) -> tuple[bool, bool]:
    leader_live = owner.pidfd is not None and _pidfd_is_live(owner.pidfd)
    keeper_live = owner.keeper_pidfd is not None and _pidfd_is_live(owner.keeper_pidfd)
    return leader_live, keeper_live


def _send_pidfd_signal(pidfd: int) -> None:
    sender = getattr(os, "pidfd_send_signal", None)
    if sender is None and platform.machine().lower() not in {
        "aarch64",
        "arm64",
        "x86_64",
        "amd64",
    }:
        raise ProcessGroupCleanupError("Linux renderer requires pidfd_send_signal support")
    try:
        if sender is not None:
            sender(pidfd, signal.SIGKILL)
        else:
            libc = ctypes.CDLL(None, use_errno=True)
            if libc.syscall(_PIDFD_SEND_SIGNAL_SYSCALL, pidfd, signal.SIGKILL, None, 0) != 0:
                error = ctypes.get_errno()
                raise OSError(error, os.strerror(error))
    except ProcessLookupError:
        pass
    except OSError as error:
        raise ProcessGroupCleanupError("renderer process anchor could not be killed") from error


def kill_owned_process_group(owner: ProcessGroupSentinel) -> None:
    if owner.signal_sent:
        return
    if owner.closed:
        raise ProcessGroupCleanupError("process-group owner closed before cleanup")
    if sys.platform.startswith("linux") and owner.pidfd is None:
        raise ProcessGroupCleanupError("Linux process-group leader is not pidfd-bound")
    if not sys.platform.startswith("linux"):
        with contextlib.suppress(ProcessLookupError):
            os.killpg(owner.sentinel_pid, signal.SIGKILL)
        owner.signal_sent = True
        return
    leader_live, keeper_live = _linux_anchors_live(owner)
    if keeper_live and owner.keeper_pidfd is not None:
        _send_pidfd_signal(owner.keeper_pidfd)
    if leader_live and owner.pidfd is not None:
        _send_pidfd_signal(owner.pidfd)
    if not leader_live and not keeper_live:
        owner.namespace_owner_destroyed = True
    else:
        after_leader, after_keeper = _linux_anchors_live(owner)
        if not after_leader and not after_keeper:
            owner.namespace_owner_destroyed = True
    owner.signal_sent = leader_live or keeper_live


async def _wait_presence_closed(fd: int, timeout_seconds: float) -> bool:
    if _presence_closed_now(fd):
        return True
    loop = asyncio.get_running_loop()
    complete = loop.create_future()

    def readable() -> None:
        if complete.done():
            return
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


async def _wait_execution_namespace_gone(
    inode: int,
    timeout_seconds: float,
) -> bool:
    if timeout_seconds <= 0:
        return False
    try:
        process = await asyncio.create_subprocess_exec(
            *NAMESPACE_SCAN_COMMAND,
            str(inode),
            str(timeout_seconds),
            str(GROUP_POLL_SECONDS),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
            close_fds=True,
            start_new_session=True,
        )
    except (OSError, ValueError) as error:
        raise ProcessGroupCleanupError(
            "execution namespace scanner could not be started"
        ) from error
    try:
        try:
            returncode = await asyncio.wait_for(process.wait(), timeout_seconds)
        except TimeoutError:
            return False
    finally:
        if process.returncode is None:
            await _stop_namespace_scanner(process)
    if returncode == SCAN_GONE:
        return True
    if returncode == SCAN_STILL_PRESENT:
        return False
    if returncode == SCAN_ERROR:
        raise ProcessGroupCleanupError("execution namespace membership could not be inspected")
    raise ProcessGroupCleanupError("execution namespace scanner failed")


async def _stop_namespace_scanner(process: asyncio.subprocess.Process) -> None:
    if process.returncode is None:
        with contextlib.suppress(ProcessLookupError):
            process.kill()
    try:
        await asyncio.wait_for(process.wait(), NAMESPACE_SCAN_STOP_SECONDS)
    except TimeoutError as error:
        raise ProcessGroupCleanupError("execution namespace scanner could not be reaped") from error


async def wait_process_group_gone(
    owner: ProcessGroupSentinel,
    *,
    timeout_seconds: float = GROUP_WAIT_SECONDS,
    namespace_scanner: NamespaceScanner | None = None,
) -> bool:
    if owner.group_known_absent:
        return True
    if sys.platform.startswith("linux"):
        if owner.pidfd is None:
            raise ProcessGroupCleanupError("Linux process-group leader is not pidfd-bound")
        loop = asyncio.get_running_loop()
        deadline = loop.time() + max(0.0, timeout_seconds)
        if not await _wait_presence_closed(owner.presence_fd, timeout_seconds):
            return False
        if owner.execution_namespace_inode is not None:
            remaining = max(0.0, deadline - loop.time())
            if namespace_scanner is not None:
                return await namespace_scanner.wait_gone(
                    owner.execution_namespace_inode,
                    remaining,
                )
            return await _wait_execution_namespace_gone(
                owner.execution_namespace_inode,
                remaining,
            )
        return True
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
    *,
    namespace_scanner: NamespaceScanner | None = None,
) -> None:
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
    if namespace_scanner is None:
        group_gone = await wait_process_group_gone(
            owner,
            timeout_seconds=timeout_seconds,
        )
    else:
        group_gone = await wait_process_group_gone(
            owner,
            timeout_seconds=timeout_seconds,
            namespace_scanner=namespace_scanner,
        )
    if not group_gone:
        if kill_error is not None:
            raise ProcessGroupCleanupError(
                "process group survived a failed cleanup attempt"
            ) from kill_error
        raise ProcessGroupCleanupError("process group did not terminate")
    owner.close()


async def reap_process(
    process: asyncio.subprocess.Process,
    owner: ProcessGroupSentinel,
    timeout_seconds: float = PROCESS_WAIT_SECONDS,
    *,
    namespace_scanner: NamespaceScanner | None = None,
) -> None:
    kill_error: Exception | None = None
    try:
        kill_owned_process_group(owner)
    except Exception as error:
        kill_error = error
        with contextlib.suppress(ProcessLookupError):
            process.kill()
    _close_process_transport(process)
    await wait_process_reaped(process, timeout_seconds)
    if namespace_scanner is None:
        group_gone = await wait_process_group_gone(
            owner,
            timeout_seconds=timeout_seconds,
        )
    else:
        group_gone = await wait_process_group_gone(
            owner,
            timeout_seconds=timeout_seconds,
            namespace_scanner=namespace_scanner,
        )
    if not group_gone:
        if kill_error is not None:
            raise ProcessGroupCleanupError(
                "process group survived a failed cleanup attempt"
            ) from kill_error
        raise ProcessGroupCleanupError("process group did not terminate")
    owner.close()
