from __future__ import annotations

import asyncio
import contextlib
import os
import struct
import sys

from .process_group import (
    PROCESS_WAIT_SECONDS,
    ProcessGroupCleanupError,
    ProcessGroupSentinel,
    bind_keeper_process_group,
    bind_process_group,
    reap_process,
    wait_process_reaped,
)
from .sentinel import (
    _STATUS_BYTES,
    SENTINEL_PROGRAM,
    _authorize_sentinel,
    _close_on_exec_pipe,
    read_keeper_pid,
    read_worker_started,
)


def _close_descriptors(*descriptors: int | None) -> None:
    for descriptor in descriptors:
        if descriptor is not None:
            with contextlib.suppress(OSError):
                os.close(descriptor)


async def spawn_owned_worker(
    command: tuple[str, ...],
    environment: dict[str, str],
    identity_fd: int | None,
    *,
    deadline: float | None = None,
) -> tuple[asyncio.subprocess.Process, ProcessGroupSentinel, int]:
    status_read = status_write = presence_read = presence_write = None
    authorization_read = authorization_write = None
    startup_report_read = startup_report_write = None
    process: asyncio.subprocess.Process | None = None
    owner: ProcessGroupSentinel | None = None
    startup_deadline = deadline
    if startup_deadline is None:
        startup_deadline = asyncio.get_running_loop().time() + PROCESS_WAIT_SECONDS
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
        _close_descriptors(
            status_write,
            presence_write,
            authorization_read,
            startup_report_write,
        )
        status_write = presence_write = authorization_read = startup_report_write = None
        presence_owner = presence_read
        presence_read = None
        owner = bind_process_group(process, presence_owner)
        keeper_pid = await read_keeper_pid(startup_report_read, startup_deadline)
        bind_keeper_process_group(owner, keeper_pid)
        _authorize_sentinel(authorization_write)
        os.close(authorization_write)
        authorization_write = None
        await read_worker_started(startup_report_read, startup_deadline)
        os.close(startup_report_read)
        startup_report_read = None
        return process, owner, status_read
    except BaseException as primary_error:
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
        cleanup_error: Exception | None = None
        if process is not None:
            if owner is not None:
                try:
                    await reap_process(
                        process,
                        owner,
                        timeout_seconds=PROCESS_WAIT_SECONDS,
                    )
                except Exception as error:
                    cleanup_error = error
            else:
                try:
                    await wait_process_reaped(process, PROCESS_WAIT_SECONDS)
                except Exception as error:
                    cleanup_error = error
        if cleanup_error is not None:
            primary_error.add_note(f"renderer spawn cleanup also failed: {cleanup_error}")
        raise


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
