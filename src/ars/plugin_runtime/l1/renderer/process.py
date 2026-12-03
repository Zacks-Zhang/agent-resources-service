from __future__ import annotations

import asyncio
import contextlib
import os
import socket
import struct
import sys

from .execution_namespace import execution_namespace_inode, verify_execution_namespace_init
from .namespace_scan import NamespaceScanner
from .process_group import (
    PROCESS_WAIT_SECONDS,
    ProcessGroupCleanupError,
    ProcessGroupSentinel,
    _pidfd_is_live,
    bind_keeper_process_group,
    bind_process_group,
    reap_process,
    revoke_keeper_process_group,
    wait_process_reaped,
)
from .sentinel import (
    _STATUS_BYTES,
    SENTINEL_PROGRAM,
    KeeperStartupReport,
    _authorize_sentinel,
    _close_on_exec_pipe,
    read_keeper_report,
    read_worker_started,
)


class SpawnCleanupError(RuntimeError):
    def __init__(
        self,
        primary_error: BaseException,
        process: asyncio.subprocess.Process,
        owner: ProcessGroupSentinel | None,
        cleanup_error: Exception,
    ) -> None:
        super().__init__("renderer spawn cleanup failed")
        self.primary_error = primary_error
        self.process = process
        self.owner = owner
        self.cleanup_error = cleanup_error


def _close_descriptors(*descriptors: int | None) -> None:
    for descriptor in descriptors:
        if descriptor is not None:
            with contextlib.suppress(OSError):
                os.close(descriptor)


def _require_startup_deadline(deadline: float) -> None:
    if asyncio.get_running_loop().time() >= deadline:
        raise TimeoutError("renderer startup exceeded its deadline")


def _require_startup_anchors(owner: ProcessGroupSentinel) -> None:
    if not sys.platform.startswith("linux"):
        return
    if (
        owner.pidfd is None
        or owner.keeper_pidfd is None
        or not _pidfd_is_live(owner.pidfd)
        or not _pidfd_is_live(owner.keeper_pidfd)
    ):
        raise OSError("renderer startup process anchors disappeared")


def _bind_and_verify_startup_anchors(
    owner: ProcessGroupSentinel,
    report: KeeperStartupReport,
    deadline: float,
) -> None:
    bind_keeper_process_group(owner, report.pid, report.pidfd)
    try:
        _require_startup_deadline(deadline)
        _require_startup_anchors(owner)
        verify_execution_namespace_init(report.pid)
        if sys.platform.startswith("linux"):
            owner.execution_namespace_inode = execution_namespace_inode(report.pid)
        _require_startup_deadline(deadline)
        _require_startup_anchors(owner)
        _require_startup_deadline(deadline)
    except BaseException:
        revoke_keeper_process_group(owner)
        raise


async def _cleanup_spawn_failure(
    process: asyncio.subprocess.Process | None,
    owner: ProcessGroupSentinel | None,
    namespace_scanner: NamespaceScanner | None,
) -> Exception | None:
    if process is None:
        return None
    try:
        if owner is None:
            await wait_process_reaped(process, PROCESS_WAIT_SECONDS)
        elif namespace_scanner is None:
            await reap_process(
                process,
                owner,
                timeout_seconds=PROCESS_WAIT_SECONDS,
            )
        else:
            await reap_process(
                process,
                owner,
                timeout_seconds=PROCESS_WAIT_SECONDS,
                namespace_scanner=namespace_scanner,
            )
    except Exception as error:
        return error
    return None


async def spawn_owned_worker(
    command: tuple[str, ...],
    environment: dict[str, str],
    identity_fd: int | None,
    *,
    deadline: float | None = None,
    namespace_scanner: NamespaceScanner | None = None,
) -> tuple[asyncio.subprocess.Process, ProcessGroupSentinel, int]:
    status_read = status_write = presence_read = presence_write = None
    authorization_read = authorization_write = None
    startup_report_write = None
    startup_reader: socket.socket | None = None
    startup_writer: socket.socket | None = None
    process: asyncio.subprocess.Process | None = None
    owner: ProcessGroupSentinel | None = None
    startup_deadline = deadline
    if startup_deadline is None:
        startup_deadline = asyncio.get_running_loop().time() + PROCESS_WAIT_SECONDS
    try:
        status_read, status_write = _close_on_exec_pipe()
        presence_read, presence_write = _close_on_exec_pipe()
        authorization_read, authorization_write = _close_on_exec_pipe()
        startup_reader, startup_writer = socket.socketpair()
        startup_report_write = startup_writer.fileno()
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
        _close_descriptors(
            status_write,
            presence_write,
            authorization_read,
        )
        status_write = presence_write = authorization_read = startup_report_write = None
        startup_writer.close()
        startup_writer = None
        presence_owner = presence_read
        presence_read = None
        owner = bind_process_group(process, presence_owner)
        report = await read_keeper_report(startup_reader, startup_deadline)
        _bind_and_verify_startup_anchors(owner, report, startup_deadline)
        _authorize_sentinel(authorization_write)
        os.close(authorization_write)
        authorization_write = None
        await read_worker_started(startup_reader, startup_deadline)
        startup_reader.close()
        startup_reader = None
        return process, owner, status_read
    except BaseException as primary_error:
        _close_descriptors(
            status_read,
            status_write,
            presence_read,
            presence_write,
            authorization_read,
            authorization_write,
        )
        if startup_writer is not None:
            startup_writer.close()
            startup_writer = None
        if startup_reader is not None:
            startup_reader.close()
            startup_reader = None
        startup_report_write = None
        cleanup_error = await _cleanup_spawn_failure(
            process,
            owner,
            namespace_scanner,
        )
        if cleanup_error is not None:
            assert process is not None
            raise SpawnCleanupError(
                primary_error,
                process,
                owner,
                cleanup_error,
            ) from primary_error
        raise


async def read_worker_exit(status_fd: int) -> int:
    loop = asyncio.get_running_loop()
    complete = loop.create_future()
    payload = bytearray()
    os.set_blocking(status_fd, False)

    def readable() -> None:
        if complete.done():
            return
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
