from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from ars.api import router
from ars.composition import startup
from ars.settings import AppSettings


def create_app(settings: AppSettings | None = None) -> FastAPI:
    resolved = settings if settings is not None else AppSettings.from_environment()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
        runtime = await startup(resolved)
        app.state.runtime = runtime
        app.state.readiness_checker = runtime.readiness
        try:
            yield
        finally:
            await runtime.aclose()

    app = FastAPI(lifespan=lifespan)
    app.include_router(router)
    return app
