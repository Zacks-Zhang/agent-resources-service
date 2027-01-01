from collections.abc import Callable
from http import HTTPStatus

from fastapi import FastAPI
from fastapi.testclient import TestClient
from pytest_bdd import scenario

import ars.main
from ars.api.health import router as health_router
from ars.main import create_app
from ars.settings import AppSettings


@scenario("../features/health.feature", "Service is healthy")
def test_health() -> None:
    pass


@scenario("../features/health.feature", "Service is ready when all database pools respond")
def test_ready() -> None:
    pass


@scenario("../features/health.feature", "Service is not ready when a database pool is unavailable")
def test_not_ready() -> None:
    pass


def test_app_factory_creates_independent_apps(
    appwire_settings: Callable[..., AppSettings],
) -> None:
    settings = appwire_settings()
    first = create_app(settings)
    second = create_app(settings)

    assert isinstance(first, FastAPI)
    assert first is not second
    assert first.state is not second.state


def test_ready_before_startup_reports_runtime_not_initialized() -> None:
    app = FastAPI()
    app.include_router(health_router)
    with TestClient(app) as client:
        response = client.get("/ready")
    assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE
    assert response.json() == {
        "status": "not_ready",
        "checks": {},
        "errors": [{"code": "runtime_not_initialized"}],
    }


def test_module_import_does_not_build_module_level_app() -> None:
    assert not hasattr(ars.main, "app")
