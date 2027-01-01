from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from ars.api import router
from ars.composition import McpPortOverrides, startup
from ars.settings import AppSettings


def create_app(
    settings: AppSettings | None = None, *, mcp_ports: McpPortOverrides | None = None
) -> FastAPI:
    resolved = settings if settings is not None else AppSettings.from_environment()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
        runtime = await startup(resolved, mcp_ports=mcp_ports)
        app.state.runtime = runtime
        app.state.readiness_checker = runtime.readiness
        app.state.memory_services = runtime.memory_services
        app.state.memory_caller_scope_authenticator = runtime.memory_caller_scope_authenticator
        app.state.mcp_control_plane_services = runtime.mcp_services
        app.state.mcp_caller_scope_authenticator = runtime.mcp_caller_scope_authenticator
        try:
            yield
        finally:
            await runtime.aclose()

    app = FastAPI(lifespan=lifespan)
    app.include_router(router)
    return app
