"""Gherkin acceptance for features/appwire/memory_wiring.feature with real PostgreSQL."""

# fmt: off
from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Callable, Iterator, Sequence
from datetime import UTC, datetime, timedelta
from http import HTTPStatus
from typing import Any

import pytest
from fastapi.testclient import TestClient
from integration.app import runtime as harness
from pytest_bdd import given, scenarios, then, when
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from ars import composition
from ars.domains.mcp.api import auth as mcp_auth
from ars.domains.memory.api import auth as memory_auth
from ars.domains.memory.application.services import ApplicationMemoryServices
from ars.main import create_app
from ars.settings import AppSettings

type Ctx = dict[str, Any]
type Headers = dict[str, str]
Settings = Callable[..., AppSettings]
_MEMORY_SCOPE, _MEMORY_ADMIN_SCOPE = "memory:caller", "memory:admin"
_ADMIN_SCOPES = (_MEMORY_SCOPE, _MEMORY_ADMIN_SCOPE)
_CAPABILITIES = {
    "provider_id": "builtin-memory", "protocol_version": "1.0.0", "max_top_k": 100,
    "supports_vector_search": False, "supports_extraction": False,
    "supports_external_forget": False,
}
_UNREACHABLE_IDENTITY = (
    "postgresql+asyncpg://identity_app:local-only-password@127.0.0.1:1/ars_persistence"
)
_FAKE_ASSERTION = (
    "eyJhbGciOiJFZERTQSIsImtpZCI6Im1pc3Npbmcta2V5IiwidHlwIjoiSldUIn0."
    "eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLnRlc3QifQ."
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

@pytest.fixture
def ctx() -> Ctx:
    return {}

@pytest.fixture
def client(appwire_settings: Settings, ctx: Ctx) -> Iterator[TestClient]:
    settings = appwire_settings()
    with TestClient(create_app(settings)) as test_client:
        suffix = uuid.uuid4().hex
        ctx.update(settings=settings, client=test_client, tenant=f"tenant-{suffix}",
                   caller_a=f"caller-a-{suffix}", caller_b=f"caller-b-{suffix}",
                   space=f"space-{suffix}")
        yield test_client

def _headers(ctx: Ctx, *, caller_key: str = "caller_a", scopes: Sequence[str] = (_MEMORY_SCOPE,),
             extra: Headers | None = None) -> Headers:
    settings: AppSettings = ctx["settings"]
    token = mcp_auth.encode_scope_token(
        tenant_id=str(ctx["tenant"]), caller_id=str(ctx[caller_key]), scopes=scopes,
        key=settings.caller_scope_hmac_key, expires_at=datetime.now(UTC) + timedelta(hours=1))
    return {mcp_auth.SCOPE_HEADER: token, "Idempotency-Key": uuid.uuid4().hex, **(extra or {})}

def _base(ctx: Ctx, *, caller_key: str = "caller_a") -> str:
    return f"/api/v1/callers/{ctx[caller_key]}"

def _post(ctx: Ctx, path: str, body: dict[str, object], headers: Headers) -> Any:
    return ctx["client"].post(path, json=body, headers=headers)

def _space_with_item(ctx: Ctx) -> None:
    now = datetime.now(UTC)
    created = _post(ctx, f"{_base(ctx)}/memory-spaces",
                    {"space_id": ctx["space"], "retention_days": 30},
                    _headers(ctx, scopes=_ADMIN_SCOPES))
    assert created.status_code == HTTPStatus.CREATED, created.text
    item = _post(ctx, f"{_base(ctx)}/memory-items", {
        "space_id": ctx["space"], "kind": "semantic", "content": "wiring item content",
        "valid_from": (now - timedelta(minutes=1)).isoformat(), "valid_until": None,
        "importance": 50, "provenance": []}, _headers(ctx))
    assert item.status_code == HTTPStatus.CREATED, item.text
    ctx["item_id"] = item.json()["item_id"]

def _assert_no_artifact(artifact: Any) -> None:
    assert artifact.status_code == HTTPStatus.CONFLICT, artifact.text
    assert artifact.json()["code"] == "export_not_ready"

def _poll_task(ctx: Ctx, expected: str) -> dict[str, Any]:
    deadline, last = time.monotonic() + 10.0, {}
    while time.monotonic() < deadline:
        response = ctx["client"].get(f"{_base(ctx)}/memory/tasks/{ctx['task_id']}",
                                     headers=_headers(ctx))
        assert response.status_code == HTTPStatus.OK, response.text
        last = response.json()
        if last["status"] == expected:
            return last
        time.sleep(0.05)
    raise AssertionError(f"task did not reach {expected}: {last}")

@given("a PostgreSQL server with identity, memory and mcp migration targets")
def postgres_server(appwire_postgres: harness.AppwirePostgres) -> None:
    assert appwire_postgres.port > 0

@when("the application starts with complete settings")
def start_application(client: TestClient) -> None:
    assert client.get("/ready").status_code == HTTPStatus.OK

@then("the memory capabilities endpoint reports the builtin provider contract")
def capabilities_contract(client: TestClient, ctx: Ctx) -> None:
    response = client.get(f"{_base(ctx)}/memory/capabilities", headers=_headers(ctx))
    assert response.status_code == HTTPStatus.OK and response.json() == _CAPABILITIES, response.text

@then("caller A creates a space with an item and reads both back through the real app")
def space_item_roundtrip(client: TestClient, ctx: Ctx) -> None:
    _space_with_item(ctx)
    space = client.get(f"{_base(ctx)}/memory-spaces/{ctx['space']}", headers=_headers(ctx))
    item = client.get(f"{_base(ctx)}/memory-items/{ctx['item_id']}", headers=_headers(ctx))
    assert space.status_code == HTTPStatus.OK and space.json()["status"] == "active", space.text
    assert item.status_code == HTTPStatus.OK, item.text
    assert item.json()["content"] == "wiring item content" and item.json()["revision"] == 1

@when("caller A creates a space with an item and an export task")
def create_space_item_export(ctx: Ctx) -> None:
    _space_with_item(ctx)
    response = _post(ctx, f"{_base(ctx)}/memory-spaces/{ctx['space']}:export", {"max_items": 10},
                     _headers(ctx, scopes=_ADMIN_SCOPES))
    assert response.status_code == HTTPStatus.ACCEPTED, response.text
    ctx["task_id"] = response.json()["task_id"]

@then("caller B cannot read caller A's space, item or task")
def cross_caller_isolation(ctx: Ctx) -> None:
    headers = _headers(ctx, caller_key="caller_b")
    for suffix in (f"memory-spaces/{ctx['space']}", f"memory-items/{ctx['item_id']}",
                   f"memory/tasks/{ctx['task_id']}"):
        response = ctx["client"].get(f"{_base(ctx, caller_key='caller_b')}/{suffix}",
                                     headers=headers)
        assert response.status_code == HTTPStatus.NOT_FOUND, response.text
        assert "wiring item content" not in response.text

async def _seed_client(ctx: Ctx, port: int, scopes: tuple[str, ...]) -> None:
    async with harness.identity_session_factory(port) as factory:
        await harness.register_memory_client(factory, tenant_id=str(ctx["tenant"]),
                                             caller_id=str(ctx["caller_a"]), scopes=scopes)

@when("the caller identity is seeded with memory scopes")
def seed_scoped(ctx: Ctx, appwire_postgres: harness.AppwirePostgres) -> None:
    asyncio.run(_seed_client(ctx, appwire_postgres.port, _ADMIN_SCOPES))

@when("the caller identity is seeded without memory scopes")
def seed_unscoped(ctx: Ctx, appwire_postgres: harness.AppwirePostgres) -> None:
    asyncio.run(_seed_client(ctx, appwire_postgres.port, ("resources:read",)))

@when("caller A forgets a space with items")
def forget_space(ctx: Ctx) -> None:
    _space_with_item(ctx)
    response = _post(ctx, f"{_base(ctx)}/memory-spaces/{ctx['space']}:forget",
                     {"reason": "user request"}, _headers(ctx, scopes=_ADMIN_SCOPES))
    assert response.status_code == HTTPStatus.ACCEPTED, response.text
    assert response.json()["status"] == "queued"
    ctx["task_id"] = response.json()["task_id"]
    assert response.headers["Location"] == f"{_base(ctx)}/memory/tasks/{ctx['task_id']}"

@then("the forget task succeeds and leaves items tombstoned without export artifacts")
def forget_success(ctx: Ctx) -> None:
    task = _poll_task(ctx, "succeeded")
    assert task["operation"] == "forget" and "error" not in task
    assert task["result_ref"] == f"ars://memory/forget/{ctx['task_id']}"
    extension = task["extensions"]["com.omniagent.ars/memory"]
    assert extension == {"space_id": ctx["space"], "kind": "forget", "max_items": None,
                         "external_cleanup": "not_required", "compliance": "compliant"}
    client = ctx["client"]
    space = client.get(f"{_base(ctx)}/memory-spaces/{ctx['space']}", headers=_headers(ctx))
    assert space.status_code == HTTPStatus.OK and space.json()["status"] == "forgotten", space.text
    item = client.get(f"{_base(ctx)}/memory-items/{ctx['item_id']}", headers=_headers(ctx))
    assert item.status_code == HTTPStatus.NOT_FOUND, item.text
    assert item.json()["code"] == "item_not_found"
    artifact = client.get(f"{_base(ctx)}/memory/tasks/{ctx['task_id']}/export",
                          headers=_headers(ctx, scopes=_ADMIN_SCOPES))
    _assert_no_artifact(artifact)
    assert "wiring item content" not in artifact.text

@then("the forget task fails with task authorization denied")
def forget_denied(ctx: Ctx) -> None:
    task = _poll_task(ctx, "failed")
    assert task["error"]["code"] == "task_authorization_denied" and "result_ref" not in task
    assert "wiring item content" not in str(task)
    artifact = ctx["client"].get(f"{_base(ctx)}/memory/tasks/{ctx['task_id']}/export",
                                 headers=_headers(ctx, scopes=_ADMIN_SCOPES))
    _assert_no_artifact(artifact)

@when("the caller actor identity is seeded with a real assertion")
def seed_actor(ctx: Ctx, appwire_postgres: harness.AppwirePostgres) -> None:
    async def seed() -> None:
        async with harness.identity_session_factory(appwire_postgres.port) as factory:
            ctx["assertion"] = await harness.seed_memory_actor(
                factory, tenant_id=str(ctx["tenant"]), caller_id=str(ctx["caller_a"]))
    asyncio.run(seed())

@then("caller A reads memory capabilities with a valid actor assertion")
def valid_assertion(ctx: Ctx) -> None:
    response = ctx["client"].get(f"{_base(ctx)}/memory/capabilities", headers=_headers(
        ctx, extra={memory_auth.ASSERTION_HEADER: str(ctx["assertion"])}))
    assert response.status_code == HTTPStatus.OK and response.json() == _CAPABILITIES, response.text

@when("caller A sends memory capabilities with a tampered actor assertion")
def tampered_assertion(ctx: Ctx) -> None:
    assertion = str(ctx["assertion"])
    ctx["tampered"] = assertion[:-2] + ("AA" if not assertion.endswith("AA") else "BB")
    ctx["response"] = ctx["client"].get(f"{_base(ctx)}/memory/capabilities", headers=_headers(
        ctx, extra={memory_auth.ASSERTION_HEADER: str(ctx["tampered"])}))

@then("the request is rejected as authentication required without leaking secrets")
def rejected_without_leak(ctx: Ctx) -> None:
    response = ctx["response"]
    assert response.status_code == HTTPStatus.UNAUTHORIZED, response.text
    assert response.json()["code"] == "authentication_required"
    settings: AppSettings = ctx["settings"]
    secrets = (ctx["assertion"], ctx["tampered"], ctx["tenant"], "T1001", "Traceback",
               settings.caller_scope_hmac_key.decode("utf-8"), "identity authorization rejected")
    for secret in secrets:
        assert str(secret) not in response.text

def _token(settings: AppSettings, tenant: str, caller: str, scopes: Sequence[str]) -> Headers:
    return {mcp_auth.SCOPE_HEADER: mcp_auth.encode_scope_token(
        tenant_id=tenant, caller_id=caller, scopes=scopes, key=settings.caller_scope_hmac_key,
        expires_at=datetime.now(UTC) + timedelta(hours=1))}

def test_unreachable_identity_fails_actor_assertions_closed(appwire_settings: Settings) -> None:
    settings = appwire_settings(identity_database_url=_UNREACHABLE_IDENTITY)
    suffix = uuid.uuid4().hex
    tenant, caller = f"tenant-{suffix}", f"caller-{suffix}"
    headers = _token(settings, tenant, caller, (_MEMORY_SCOPE,))
    base = f"/api/v1/callers/{caller}/memory/capabilities"
    with TestClient(create_app(settings)) as client:
        available = client.get(base, headers=headers)
        rejected = client.get(
            base, headers=headers | {memory_auth.ASSERTION_HEADER: _FAKE_ASSERTION})
    assert available.status_code == HTTPStatus.OK, available.text
    assert rejected.status_code == HTTPStatus.UNAUTHORIZED, rejected.text
    assert rejected.json()["code"] == "authentication_required"
    for secret in ("127.0.0.1", "local-only-password", "postgresql", "Traceback"):
        assert secret not in rejected.text

def test_unseeded_caller_forget_stays_nonterminal_without_artifact(
    appwire_settings: Settings,
) -> None:
    settings = appwire_settings()
    suffix = uuid.uuid4().hex
    tenant, caller, space = f"tenant-{suffix}", f"caller-{suffix}", f"space-{suffix}"
    headers = _token(settings, tenant, caller, _ADMIN_SCOPES)
    base = f"/api/v1/callers/{caller}"
    with TestClient(create_app(settings)) as client:
        created = client.post(
            f"{base}/memory-spaces", json={"space_id": space, "retention_days": 30},
            headers=headers | {"Idempotency-Key": uuid.uuid4().hex})
        assert created.status_code == HTTPStatus.CREATED, created.text
        accepted = client.post(
            f"{base}/memory-spaces/{space}:forget", json={"reason": "user request"},
            headers=headers | {"Idempotency-Key": uuid.uuid4().hex})
        assert accepted.status_code == HTTPStatus.ACCEPTED, accepted.text
        task_id = accepted.json()["task_id"]
        time.sleep(0.5)
        task = client.get(f"{base}/memory/tasks/{task_id}", headers=headers)
        artifact = client.get(f"{base}/memory/tasks/{task_id}/export", headers=headers)
    assert task.status_code == HTTPStatus.OK and task.json()["status"] in {"queued", "running"}
    assert "error" not in task.json()
    _assert_no_artifact(artifact)

def test_memory_wiring_uses_role_isolated_pools_and_real_authorizer(
    appwire_settings: Settings,
) -> None:
    settings = appwire_settings()
    assert "://identity_app:" in settings.identity_database_url
    assert "://memory_app:" in settings.memory_database_url
    assert settings.identity_database_url != settings.memory_database_url
    pools = composition.create_pools(settings)

    async def check() -> str:
        try:
            wiring = composition.build_memory_services(
                settings, pools, composition.PostgresIdentityFence(pools.identity.factory),
                composition.SystemClock())
            assert isinstance(wiring.services, ApplicationMemoryServices)
            assert isinstance(wiring.services.actor_verifier, memory_auth.KernelActorVerifier)
            assert isinstance(wiring.caller_scope_authenticator, mcp_auth.CallerScopeAuthenticator)
            assert wiring.caller_scope_authenticator.key == settings.caller_scope_hmac_key
            async with pools.memory.factory() as session:
                with pytest.raises(DBAPIError) as caught:
                    await session.execute(text("SELECT count(*) FROM identity.caller_clients"))
            return str(getattr(caught.value.orig, "sqlstate", ""))
        finally:
            await pools.aclose()

    assert asyncio.run(check()) == "42501"

scenarios("../../../features/appwire/memory_wiring.feature")
# fmt: on
