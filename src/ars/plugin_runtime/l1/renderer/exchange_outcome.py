from __future__ import annotations

import asyncio
import signal
from collections.abc import Callable

from .errors import ErrorCode, RendererError
from .ipc import IpcOverrun, OutputOverrun, ProtocolFailure, WorkerExit
from .sentinel import SENTINEL_EXEC_FAILED


async def await_exchange_outcome(
    exchange: asyncio.Task[object],
    aborted: asyncio.Task[bool],
    abort: asyncio.Event,
    deadline: float,
    is_closed: Callable[[], bool],
) -> object:
    timeout = max(0.0, deadline - asyncio.get_running_loop().time())
    done, _ = await asyncio.wait(
        {exchange, aborted},
        timeout=timeout,
        return_when=asyncio.FIRST_COMPLETED,
    )
    if exchange not in done:
        reason = ErrorCode.UNAVAILABLE if abort.is_set() else ErrorCode.TIMEOUT
        raise RendererError(reason)
    try:
        result = await exchange_result(exchange)
    except RendererError:
        if is_closed():
            raise RendererError(ErrorCode.UNAVAILABLE) from None
        raise
    if is_closed():
        raise RendererError(ErrorCode.UNAVAILABLE)
    return result


async def exchange_result(exchange: asyncio.Task[object]) -> object:
    try:
        return await exchange
    except IpcOverrun as error:
        raise RendererError(ErrorCode.RESOURCE_EXHAUSTED) from error
    except OutputOverrun as error:
        raise RendererError(ErrorCode.RESOURCE_EXHAUSTED) from error
    except WorkerExit as error:
        if error.returncode == -signal.SIGXCPU:
            raise RendererError(ErrorCode.RESOURCE_EXHAUSTED) from error
        if error.returncode == SENTINEL_EXEC_FAILED:
            raise RendererError(ErrorCode.UNAVAILABLE) from error
        raise RendererError(ErrorCode.WORKER_CRASHED) from error
    except (ProtocolFailure, BrokenPipeError) as error:
        raise RendererError(ErrorCode.WORKER_CRASHED) from error
