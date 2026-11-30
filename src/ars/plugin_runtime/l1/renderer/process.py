from __future__ import annotations

import asyncio
import contextlib
import os
import signal

GROUP_WAIT_SECONDS = 1.0
GROUP_POLL_SECONDS = 0.01


class ProcessGroupCleanupError(RuntimeError):
    pass


def kill_process_group(process: asyncio.subprocess.Process) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(process.pid, signal.SIGKILL)


def process_group_exists(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


async def wait_process_group_gone(
    pgid: int,
    *,
    timeout_seconds: float = GROUP_WAIT_SECONDS,
) -> bool:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout_seconds
    while process_group_exists(pgid):
        if loop.time() >= deadline:
            return False
        await asyncio.sleep(GROUP_POLL_SECONDS)
    return True


async def settle_exchange(
    process: asyncio.subprocess.Process,
    exchange: asyncio.Task[object],
    timeout_seconds: float,
) -> None:
    kill_process_group(process)
    with contextlib.suppress(ChildProcessError):
        await process.wait()
    try:
        await asyncio.wait_for(asyncio.shield(exchange), timeout_seconds)
    except (TimeoutError, asyncio.CancelledError):
        exchange.cancel()
        await asyncio.gather(exchange, return_exceptions=True)
    except Exception:
        pass
    if not await wait_process_group_gone(process.pid):
        raise ProcessGroupCleanupError("process group did not terminate")


async def reap_process(process: asyncio.subprocess.Process) -> None:
    kill_process_group(process)
    with contextlib.suppress(ChildProcessError):
        await process.wait()
    if not await wait_process_group_gone(process.pid):
        raise ProcessGroupCleanupError("process group did not terminate")
