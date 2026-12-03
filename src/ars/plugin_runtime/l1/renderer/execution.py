from __future__ import annotations

import asyncio
import contextlib
import os
from dataclasses import dataclass

from .errors import ErrorCode, RendererError
from .namespace_scan import NamespaceScanner
from .process_group import (
    ProcessGroupSentinel,
    reap_process,
    settle_exchange,
    wait_process_reaped,
)

CLEANUP_SECONDS = 1.0


def public_error_code(
    error: Exception,
    cleanup: ExecutionCleanup | None,
    closed: bool,
) -> ErrorCode:
    if isinstance(error, RendererError):
        return error.code
    if cleanup is not None and cleanup.public_error_code is not None:
        return cleanup.public_error_code
    return ErrorCode.UNAVAILABLE if closed else ErrorCode.WORKER_CRASHED


@dataclass(slots=True)
class ExecutionCleanup:
    process: asyncio.subprocess.Process | None = None
    owner: ProcessGroupSentinel | None = None
    exchange: asyncio.Task[object] | None = None
    aborted: asyncio.Task[bool] | None = None
    status_read: int | None = None
    resources_cleaned: bool = False
    public_error_code: ErrorCode | None = None

    async def run(
        self,
        namespace_scanner: NamespaceScanner,
        *,
        close_scanner: bool,
    ) -> None:
        if not self.resources_cleaned:
            await cleanup_execution(
                self.process,
                self.owner,
                self.exchange,
                self.aborted,
                namespace_scanner=namespace_scanner,
            )
            self.resources_cleaned = True
        if close_scanner:
            await namespace_scanner.close()
        if self.status_read is not None:
            with contextlib.suppress(OSError):
                os.close(self.status_read)
            self.status_read = None


async def cleanup_execution(
    process: asyncio.subprocess.Process | None,
    owner: ProcessGroupSentinel | None,
    exchange: asyncio.Task[object] | None,
    aborted: asyncio.Task[bool] | None,
    *,
    namespace_scanner: NamespaceScanner | None = None,
) -> None:
    if aborted is not None:
        aborted.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await aborted
    if process is None:
        if owner is not None:
            owner.close()
        return
    if owner is None:
        await wait_process_reaped(process)
        return
    if exchange is None:
        if namespace_scanner is None:
            await reap_process(process, owner)
        else:
            await reap_process(
                process,
                owner,
                namespace_scanner=namespace_scanner,
            )
    elif namespace_scanner is None:
        await settle_exchange(process, owner, exchange, CLEANUP_SECONDS)
    else:
        await settle_exchange(
            process,
            owner,
            exchange,
            CLEANUP_SECONDS,
            namespace_scanner=namespace_scanner,
        )
