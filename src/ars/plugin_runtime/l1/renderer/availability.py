from __future__ import annotations

import asyncio
import platform
from collections.abc import Callable

from .errors import ErrorCode, RendererError
from .reaper import Pid1ReaperCapability


async def verify_renderer_available(
    cached: Pid1ReaperCapability,
    deadline: float | None,
    *,
    detector: Callable[[], Pid1ReaperCapability],
    verifier: Callable[[Pid1ReaperCapability, Callable[[], Pid1ReaperCapability]], bool],
) -> None:
    if platform.system() != "Linux":
        return
    verification = asyncio.create_task(asyncio.to_thread(verifier, cached, detector))
    try:
        if deadline is None:
            verified = await verification
        else:
            remaining = max(0.0, deadline - asyncio.get_running_loop().time())
            done, _ = await asyncio.wait({verification}, timeout=remaining)
            if verification not in done:
                verification.cancel()
                await asyncio.gather(verification, return_exceptions=True)
                raise RendererError(ErrorCode.TIMEOUT)
            verified = verification.result()
    except RendererError:
        raise
    except Exception as error:
        raise RendererError(ErrorCode.UNAVAILABLE) from error
    if not verified:
        raise RendererError(ErrorCode.UNAVAILABLE)
    if deadline is not None and asyncio.get_running_loop().time() >= deadline:
        raise RendererError(ErrorCode.TIMEOUT)
