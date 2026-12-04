"""管理/诊断 API 的 BDD 步骤：真实 FastAPI 入口 + 真实服务。"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest
from bdd_support import NOW, CapabilityStack, LoopRunner, binding, discovered
from fastapi import FastAPI
from fastapi.testclient import TestClient
from mcp.capability.runtime import McpPostgres
from pytest_bdd import given, then, when

from ars.domains.mcp.api import build_services
from ars.domains.mcp.api.auth import (
    ADMIN_SCOPE,
    CALLER_SCOPE,
    SCOPE_HEADER,
    CallerScopeAuthenticator,
    encode_scope_token,
)
from ars.domains.mcp.api.container import ControlPlaneDependencies
from ars.domains.mcp.api.router import router
from ars.domains.mcp.domain.scope import CallerScope

HMAC_KEY = b"bdd-caller-scope-key-0123456789abcdef"
HTTP_OK = 200
HTTP_ACCEPTED = 202
HTTP_BAD_REQUEST = 400
HTTP_CONFLICT = 409
REFRESH_PATH = "/api/v1/callers/caller-a/mcp/workspaces/ws-1/capability-snapshots:refresh"
HEAD_PATH = "/api/v1/callers/caller-a/mcp/workspaces/ws-1/capability-view/head"


@pytest.fixture
def runner(clean_mcp: None) -> Any:
    loop_runner = LoopRunner()
    try:
        yield loop_runner
    finally:
        loop_runner.close()


@pytest.fixture
def capability_state() -> dict[str, Any]:
    return {}


def _token(scopes: tuple[str, ...]) -> str:
    return encode_scope_token(
        tenant_id="tenant-1",
        caller_id="caller-a",
        scopes=scopes,
        expires_at=NOW + timedelta(hours=1),
        key=HMAC_KEY,
    )


def _client(runner: LoopRunner, mcp_postgres: McpPostgres) -> tuple[CapabilityStack, TestClient]:
    stack = runner.stack(mcp_postgres, CallerScope("tenant-1", "caller-a", "ws-1"))
    app = FastAPI()
    app.include_router(router)
    app.state.mcp_control_plane_services = build_services(
        ControlPlaneDependencies(
            views=stack.views,
            keys=stack.keys,
            tasks=stack.tasks,
            bindings=stack.bindings,
            config=stack.config,
            discovery=stack.discovery,
            facts=stack.facts,
            signer=stack.signer,
            private_keys=stack.private_keys,
            clock=stack.clock,
        )
    )
    app.state.mcp_caller_scope_authenticator = CallerScopeAuthenticator(
        key=HMAC_KEY, clock=lambda: NOW
    )
    return stack, TestClient(app)


def _seed(stack: CapabilityStack) -> Any:
    async def seed() -> None:
        await stack.seed_workspace([binding()])
        await stack.seed_key("key-1")

    return seed()


@given("a management caller authenticated for one workspace")
def authenticated_caller(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> None:
    stack, client = _client(runner, mcp_postgres)
    runner.run(_seed(stack))
    capability_state["stack"] = stack
    capability_state["client"] = client
    capability_state["caller_headers"] = {SCOPE_HEADER: _token((CALLER_SCOPE,))}
    capability_state["admin_headers"] = {SCOPE_HEADER: _token((CALLER_SCOPE, ADMIN_SCOPE))}


@given("a published capability view")
def published_view(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> None:
    authenticated_caller(runner, mcp_postgres, capability_state)
    stack: CapabilityStack = capability_state["stack"]
    stack.discovery.items = (discovered(),)
    runner.run(stack.refresh())


@when("the caller refreshes snapshots with a stale If-Match base")
def stale_if_match(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    stack: CapabilityStack = capability_state["stack"]
    if runner.run(stack.head()) is None:
        stack.discovery.items = (discovered(),)
        runner.run(stack.refresh())
    response = capability_state["client"].post(
        REFRESH_PATH,
        headers={**capability_state["caller_headers"], "If-Match": "0:0:0"},
    )
    capability_state["stale_response"] = response


@then("the response is 409 with a stable error code")
def stable_409(capability_state: dict[str, Any]) -> None:
    response = capability_state["stale_response"]
    assert response.status_code == HTTP_CONFLICT
    assert response.json()["error"]["code"] in {"expected_base_mismatch", "capability_view_changed"}


@when("the caller supplies availability conclusions in a refresh request")
def availability_conclusions(capability_state: dict[str, Any]) -> None:
    response = capability_state["client"].post(
        REFRESH_PATH,
        headers=capability_state["caller_headers"],
        json={
            "expected_base": {"head_epoch": 0, "snapshot_revision": 0, "overlay_revision": 0},
            "available": True,
        },
    )
    capability_state["availability_response"] = response


@then("the request is rejected without accepting client availability")
def availability_rejected(capability_state: dict[str, Any]) -> None:
    response = capability_state["availability_response"]
    assert response.status_code == HTTP_BAD_REQUEST
    assert response.json()["error"]["code"] == "availability_not_accepted"


@then("a long refresh returns 202 with a task id and Location")
def accepted_refresh(capability_state: dict[str, Any]) -> None:
    head = (
        capability_state["client"].get(HEAD_PATH, headers=capability_state["admin_headers"]).json()
    )
    base = f"{head['snapshot_revision']}:{head['overlay_revision']}:{head['head_epoch']}"
    response = capability_state["client"].post(
        REFRESH_PATH, headers={**capability_state["caller_headers"], "If-Match": base}
    )
    assert response.status_code == HTTP_ACCEPTED
    body = response.json()
    assert body["task_id"]
    assert body["task_id"] in response.headers["location"]
    assert "workspace_id=ws-1" in response.headers["location"]


@when("an authorized management caller reads the head or a pinned view")
def read_diagnostics(capability_state: dict[str, Any]) -> None:
    client: TestClient = capability_state["client"]
    head = client.get(HEAD_PATH, headers=capability_state["admin_headers"])
    assert head.status_code == HTTP_OK
    body = head.json()
    view = client.get(
        f"/api/v1/callers/caller-a/mcp/workspaces/ws-1/capability-view/"
        f"{body['snapshot_revision']}/{body['overlay_revision']}",
        headers=capability_state["admin_headers"],
    )
    capability_state["head_response"] = head
    capability_state["view_response"] = view


@then("the response includes digests, input revisions and key state")
def diagnostics_fields(capability_state: dict[str, Any]) -> None:
    head = capability_state["head_response"].json()
    view = capability_state["view_response"].json()
    assert head["snapshot_digest"].startswith("sha256:")
    assert head["overlay_digest"].startswith("sha256:")
    assert head["basis_digest"].startswith("sha256:")
    assert head["signing_key"]["key_id"] == "key-1"
    assert head["signing_key"]["state"] == "ACTIVE"
    assert head["control_facts"]["trust_view_revision"] >= 0
    assert view["mappings"][0]["route"]["binding_control_revision"] >= 0


@then("a revoked key yields usable false")
def revoked_key_unusable(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    stack: CapabilityStack = capability_state["stack"]

    async def revoke() -> None:
        await stack.key_service.revoke(
            "key-1",
            reason="compromised",
            evidence_ref="test:revoke",
            revocation_id="rev-1",
        )

    runner.run(revoke())
    response = capability_state["client"].get(HEAD_PATH, headers=capability_state["admin_headers"])
    assert response.status_code == HTTP_OK
    assert response.json()["usable"] is False
