from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest
import yaml
from pytest_bdd import given, scenarios, then

from ars.plugin_runtime.egress_policy import (
    EgressError,
    EgressPolicy,
    EndpointDefinition,
    HttpMethod,
)

scenarios("l1_executor.feature")


@pytest.fixture
def scenario_state() -> dict[str, Any]:
    return {}


@given("the generic REST fixture manifest", target_fixture="manifest")
def generic_fixture() -> dict[str, Any]:
    return yaml.safe_load(
        Path("plugins/l1/generic-rest-tool/plugin.yaml").read_text(encoding="utf-8")
    )


@then("it exposes only the reviewed operation and output fields")
def narrow_fixture(manifest: dict[str, Any]) -> None:
    assert manifest["schema"] == "ars.l1.generic-rest-tool/v1"
    operations = manifest["operations"]
    assert len(operations) == 1
    assert operations[0]["id"] == "get_user"
    assert operations[0]["output"] == {"id": "/data/id", "name": "/data/name"}
    assert "url" not in operations[0]


class Resolver:
    async def resolve(self, host: str, port: int):
        del host, port
        return ("127.0.0.1",)


@given("a L1 endpoint allowlist with a resolver returning a private address")
def private_policy(scenario_state: dict[str, Any]) -> None:
    scenario_state["policy"] = EgressPolicy(
        (
            EndpointDefinition(
                "api",
                "https://api.example.test",
                frozenset({HttpMethod.GET}),
            ),
        ),
        resolver=Resolver(),
    )


@then("the target is rejected before any HTTP request")
def private_denied(scenario_state: dict[str, Any]) -> None:
    with pytest.raises(EgressError):
        asyncio.run(
            scenario_state["policy"].validate(
                HttpMethod.GET,
                "https://api.example.test/v1",
            )
        )
