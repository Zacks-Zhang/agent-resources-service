"""就绪检查：对三域连接池执行受超时限制的 SELECT 1，结果稳定且不泄露异常细节。"""

from __future__ import annotations

import asyncio
from typing import Literal, NotRequired, TypedDict

from sqlalchemy import text

from ars.composition.database import DatabasePools, DomainPool

DomainStatus = Literal["ok", "unavailable"]
OverallStatus = Literal["ready", "not_ready"]


class ReadinessError(TypedDict):
    code: str
    component: NotRequired[str]


class ReadinessReport(TypedDict):
    status: OverallStatus
    checks: dict[str, DomainStatus]
    errors: list[ReadinessError]


class ReadinessChecker:
    """对 identity/memory/mcp 运行时连接池执行有界 ping；仅全部成功时为 ready。"""

    def __init__(self, pools: DatabasePools, timeout_seconds: float) -> None:
        self._pools = pools
        self._timeout_seconds = timeout_seconds

    async def check(self) -> ReadinessReport:
        checks: dict[str, DomainStatus] = {}
        errors: list[ReadinessError] = []
        for domain, pool in (
            ("identity", self._pools.identity),
            ("memory", self._pools.memory),
            ("mcp", self._pools.mcp),
        ):
            if await self._ping(pool):
                checks[domain] = "ok"
            else:
                checks[domain] = "unavailable"
                errors.append({"code": "database_unavailable", "component": domain})
        status: OverallStatus = "not_ready" if errors else "ready"
        return {"status": status, "checks": checks, "errors": errors}

    async def _ping(self, pool: DomainPool) -> bool:
        try:
            async with asyncio.timeout(self._timeout_seconds):
                async with pool.factory() as session:
                    await session.execute(text("SELECT 1"))
        except Exception:
            return False
        return True
