from collections.abc import Callable, Iterator
from http import HTTPStatus

import pytest
from fastapi.testclient import TestClient
from httpx import Response
from integration.app.runtime import AppwirePostgres, start_appwire_postgres
from pytest_bdd import given, then, when

from ars.main import create_app
from ars.settings import AppSettings


@given("the service is running", target_fixture="client")
def running_client() -> Iterator[TestClient]:
    with TestClient(create_app()) as client:
        yield client


@when("a client requests the health endpoint", target_fixture="response")
def request_health(client: TestClient) -> Response:
    return client.get("/health")


@then("the response reports a healthy service")
def check_health_response(response: Response) -> None:
    assert response.status_code == HTTPStatus.OK
    assert response.json() == {"status": "ok"}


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
