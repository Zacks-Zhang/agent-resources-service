from __future__ import annotations

import asyncio
import platform
from collections.abc import Callable

from .errors import ErrorCode, RendererError
from .reaper import Pid1ReaperCapability


async def _bounded_thread(
    operation: Callable[[], object],
    deadline: float | None,
) -> object:
    loop = asyncio.get_running_loop()
    if deadline is not None and loop.time() >= deadline:
        raise RendererError(ErrorCode.TIMEOUT)
    task = asyncio.create_task(asyncio.to_thread(operation))
    if deadline is None:
        return await task
    remaining = max(0.0, deadline - loop.time())
    done, _ = await asyncio.wait({task}, timeout=remaining)
    if task not in done:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        raise RendererError(ErrorCode.TIMEOUT)
    if loop.time() >= deadline:
        raise RendererError(ErrorCode.TIMEOUT)
    return task.result()


async def resolve_renderer_capability(
    deadline: float | None,
    *,
    detector: Callable[[], Pid1ReaperCapability],
) -> Pid1ReaperCapability:
    if platform.system() != "Linux":
        return detector()
    try:
        capability = await _bounded_thread(detector, deadline)
    except RendererError:
        raise
    except Exception as error:
        raise RendererError(ErrorCode.UNAVAILABLE) from error
    if not isinstance(capability, Pid1ReaperCapability):
        raise RendererError(ErrorCode.UNAVAILABLE)
    return capability


async def verify_renderer_available(
    cached: Pid1ReaperCapability,
    deadline: float | None,
    *,
    detector: Callable[[], Pid1ReaperCapability],
    verifier: Callable[[Pid1ReaperCapability, Callable[[], Pid1ReaperCapability]], bool],
) -> None:
    if platform.system() != "Linux":
        return
    try:
        verified = await _bounded_thread(
            lambda: verifier(cached, detector),
            deadline,
        )
    except RendererError:
        raise
    except Exception as error:
        raise RendererError(ErrorCode.UNAVAILABLE) from error
    if verified is not True:
        raise RendererError(ErrorCode.UNAVAILABLE)
    if deadline is not None and asyncio.get_running_loop().time() >= deadline:
        raise RendererError(ErrorCode.TIMEOUT)
