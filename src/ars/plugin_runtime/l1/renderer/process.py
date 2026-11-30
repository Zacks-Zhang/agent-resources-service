from __future__ import annotations

import asyncio
import contextlib
import os
import signal


def kill_process_group(process: asyncio.subprocess.Process) -> None:
    if process.returncode is not None:
        return
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(process.pid, signal.SIGKILL)


async def settle_exchange(
    process: asyncio.subprocess.Process,
    exchange: asyncio.Task[object],
    timeout_seconds: float,
) -> None:
    await process.wait()
    try:
        await asyncio.wait_for(asyncio.shield(exchange), timeout_seconds)
    except (TimeoutError, asyncio.CancelledError):
        exchange.cancel()
        await asyncio.gather(exchange, return_exceptions=True)
    except Exception:
        pass


async def reap_process(process: asyncio.subprocess.Process) -> None:
    if process.returncode is None:
        kill_process_group(process)
    with contextlib.suppress(ChildProcessError):
        await process.wait()
