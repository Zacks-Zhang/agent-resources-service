"""北向 capabilities 端点：返回与 MemoryProviderSPI 同源的冻结六字段。"""

from __future__ import annotations

from dataclasses import asdict

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from ars.domains.memory.api.dependencies import Principal, Services
from ars.domains.memory.api.responses import CapabilitiesOut
from ars.domains.memory.api.routing import MemoryApiRoute

router = APIRouter(route_class=MemoryApiRoute)


@router.get(
    "/callers/{caller_id}/memory/capabilities",
    response_model=CapabilitiesOut,
    operation_id="read_capabilities",
)
async def read_capabilities(principal: Principal, services: Services) -> JSONResponse:
    return JSONResponse(content=asdict(services.capabilities))
