from __future__ import annotations

import asyncio
import contextlib

from .process import reap_process, settle_exchange

CLEANUP_SECONDS = 1.0


async def cleanup_execution(
    process: asyncio.subprocess.Process | None,
    exchange: asyncio.Task[object] | None,
    aborted: asyncio.Task[bool] | None,
) -> None:
    if aborted is not None:
        aborted.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await aborted
    if process is None:
        return
    if exchange is None:
        await reap_process(process)
    else:
        await settle_exchange(process, exchange, CLEANUP_SECONDS)
