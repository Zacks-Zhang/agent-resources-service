from fastapi import FastAPI
from pytest_bdd import scenario

from ars.main import create_app


@scenario("../features/health.feature", "Service is healthy")
def test_health() -> None:
    pass


def test_app_factory_creates_independent_apps() -> None:
    first = create_app()
    second = create_app()

    assert isinstance(first, FastAPI)
    assert first is not second
