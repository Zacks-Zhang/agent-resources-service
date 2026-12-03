from __future__ import annotations

import asyncio
import contextlib

from .namespace_scan import NamespaceScanner
from .process_group import ProcessGroupSentinel, reap_process, settle_exchange

CLEANUP_SECONDS = 1.0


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
        raise RuntimeError("renderer process is missing its group sentinel")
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
