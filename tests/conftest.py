from collections.abc import Iterator
from http import HTTPStatus

from fastapi.testclient import TestClient
from httpx import Response
from pytest_bdd import given, then, when

from ars.main import create_app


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
