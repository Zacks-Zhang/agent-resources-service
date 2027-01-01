from collections.abc import Callable, Iterator
from http import HTTPStatus

import pytest
from fastapi.testclient import TestClient
from httpx import Response
from integration.app.runtime import AppwirePostgres, start_appwire_postgres
from pytest_bdd import given, then, when

from ars.main import create_app
from ars.settings import AppSettings

_UNREACHABLE_IDENTITY_URL = (
    "postgresql+asyncpg://identity_app:local-only-password@127.0.0.1:1/ars_persistence"
)


@given("the service is running", target_fixture="client")
def running_client(appwire_settings: Callable[..., AppSettings]) -> Iterator[TestClient]:
    with TestClient(create_app(appwire_settings())) as client:
        yield client


@given(
    "the service is running with an unreachable runtime database",
    target_fixture="client",
)
def running_client_with_unreachable_database(
    appwire_settings: Callable[..., AppSettings],
) -> Iterator[TestClient]:
    settings = appwire_settings(identity_database_url=_UNREACHABLE_IDENTITY_URL)
    with TestClient(create_app(settings)) as client:
        yield client


@when("a client requests the health endpoint", target_fixture="response")
def request_health(client: TestClient) -> Response:
    return client.get("/health")


@when("a client requests the readiness endpoint", target_fixture="readiness_response")
def request_readiness(client: TestClient) -> Response:
    return client.get("/ready")


@then("the response reports a healthy service")
def check_health_response(response: Response) -> None:
    assert response.status_code == HTTPStatus.OK
    assert response.json() == {"status": "ok"}


@then("the response reports a ready service with all domain checks ok")
def check_ready_response(readiness_response: Response) -> None:
    assert readiness_response.status_code == HTTPStatus.OK
    assert readiness_response.json() == {
        "status": "ready",
        "checks": {"identity": "ok", "memory": "ok", "mcp": "ok"},
        "errors": [],
    }


@then("the response reports a not ready service without leaking database details")
def check_not_ready_response(readiness_response: Response) -> None:
    assert readiness_response.status_code == HTTPStatus.SERVICE_UNAVAILABLE
    assert readiness_response.json() == {
        "status": "not_ready",
        "checks": {"identity": "unavailable", "memory": "ok", "mcp": "ok"},
        "errors": [{"code": "database_unavailable", "component": "identity"}],
    }
    body = readiness_response.text
    assert "postgresql" not in body
    assert "127.0.0.1" not in body
    assert "local-only-password" not in body


@pytest.fixture(scope="session")
def appwire_postgres() -> Iterator[AppwirePostgres]:
    postgres = start_appwire_postgres()
    try:
        yield postgres
    finally:
        postgres.stop()


@pytest.fixture
def appwire_settings(appwire_postgres: AppwirePostgres) -> Callable[..., AppSettings]:
    return appwire_postgres.settings
