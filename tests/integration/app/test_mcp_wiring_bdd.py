"""Gherkin acceptance for features/appwire/mcp_wiring.feature with real PostgreSQL."""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from http import HTTPStatus
from typing import Any, cast

import pytest
from fastapi.testclient import TestClient
from integration.app import runtime as harness
from joserfc import jwk
from pytest_bdd import given, scenarios, then, when
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from ars.composition import McpPortOverrides
from ars.composition.clock import SystemClock
from ars.domains.mcp.api import auth as mcp_auth
from ars.domains.mcp.application.keys import KeyRegistration, SigningKeyService
from ars.domains.mcp.domain.catalog import (
    CapabilityKind,
    DiscoveredCapability,
    SourceBinding,
    SourceType,
)
from ars.domains.mcp.domain.overlay import AvailabilityReason
from ars.domains.mcp.domain.overlay_builder import MappingControlFacts
from ars.domains.mcp.domain.scope import CallerScope
from ars.domains.mcp.infrastructure import PostgresSigningKeyRepository
from ars.main import create_app
from ars.settings import AppSettings

type Ctx = dict[str, Any]
Settings = Callable[..., AppSettings]
_CALLER, _ADMIN, _PLATFORM_ADMIN = "mcp:caller", "mcp:admin", "mcp:platform-admin"
_ADMIN_SCOPES = (_CALLER, _ADMIN)
_PLATFORM_SCOPES = (_PLATFORM_ADMIN,)
_TOOL_LOCATOR = "tool://appwire-s5"
_REVOKED_REVISION = 2
_BINDING = {"binding_id": "binding-1", "binding_revision": "1", "source_type": "upstream_server"}
_BINDINGS_BODY = {
    "bindings": [_BINDING],
    "exposure_config_revision": 1,
    "alias_config_revision": 1,
}
_REVOKE_BODY = {"reason": "test revocation", "evidence_ref": "test:revoke"}


class FakePorts:
    """机构内替身：同一对象实现 discovery / facts / private_keys 三个外部端口。"""

    def __init__(self, key_id: str, private: Mapping[str, object]) -> None:
        self.key_id = key_id
        self.private = private

    async def discover(
        self, scope: CallerScope, bindings: Sequence[SourceBinding]
    ) -> tuple[DiscoveredCapability, ...]:
        return (
            DiscoveredCapability(
                binding_id="binding-1",
                binding_revision="1",
                source_type=SourceType.UPSTREAM_SERVER,
                capability_kind=CapabilityKind.TOOL,
                original_locator=_TOOL_LOCATOR,
                descriptor={"name": "appwire-s5"},
            ),
        )

    async def current_facts(
        self, scope: CallerScope, snapshot_revision: int, mapping_ids: Sequence[str]
    ) -> Mapping[str, MappingControlFacts]:
        facts = MappingControlFacts(True, AvailabilityReason.UNBOUND, 1, 1, 1, datetime.now(UTC))
        return dict.fromkeys(mapping_ids, facts)

    async def private_jwk(self, key_id: str, key_revision: int) -> Mapping[str, object] | None:
        return self.private if (key_id, key_revision) == (self.key_id, 1) else None


@pytest.fixture
def ctx() -> Ctx:
    return {}


@pytest.fixture
def stack() -> Iterator[ExitStack]:
    with ExitStack() as exit_stack:
        yield exit_stack


def _key_pair() -> tuple[Mapping[str, object], Mapping[str, object]]:
    key = jwk.generate_key("OKP", "Ed25519")
    private = cast(dict[str, object], key.as_dict(private=True))
    public = cast(dict[str, object], key.as_dict(private=False))
    return private, public


async def _seed_signing_key(
    settings: AppSettings, key_id: str, public_jwk: Mapping[str, object]
) -> None:
    engine = create_async_engine(settings.mcp_database_url, poolclass=NullPool)
    try:
        factory = async_sessionmaker(engine, expire_on_commit=False)
        now = datetime.now(UTC)
        service = SigningKeyService(keys=PostgresSigningKeyRepository(factory), clock=SystemClock())
        await service.register(
            KeyRegistration(
                key_id=key_id,
                public_jwk=public_jwk,
                not_before=now - timedelta(minutes=5),
                not_after=now + timedelta(hours=1),
                retire_at=None,
                evidence_ref="test:appwire-s5-key",
            )
        )
    finally:
        await engine.dispose()


def _headers(
    ctx: Ctx, scopes: Sequence[str] = (_CALLER,), *, caller: str = "caller"
) -> dict[str, str]:
    settings = cast(AppSettings, ctx["settings"])
    token = mcp_auth.encode_scope_token(
        tenant_id=str(ctx["tenant"]),
        caller_id=str(ctx[caller]),
        scopes=scopes,
        expires_at=datetime.now(UTC) + timedelta(hours=1),
        key=settings.caller_scope_hmac_key,
    )
    return {mcp_auth.SCOPE_HEADER: token}


def _base(ctx: Ctx, caller: str = "caller") -> str:
    return f"/api/v1/callers/{ctx[caller]}/mcp/workspaces/{ctx['workspace']}"


def _start(
    ctx: Ctx,
    stack: ExitStack,
    settings: AppSettings,
    *,
    overrides: McpPortOverrides | None = None,
    key_id: str | None = None,
) -> TestClient:
    suffix = uuid.uuid4().hex
    client = stack.enter_context(TestClient(create_app(settings, mcp_ports=overrides)))
    ctx.update(
        settings=settings,
        client=client,
        tenant=f"tenant-{suffix}",
        caller=f"caller-{suffix}",
        other_caller=f"other-{suffix}",
        workspace=f"ws-{suffix}",
        key_id=key_id if key_id is not None else f"appwire-s5-key-{suffix}",
    )
    return client


def _get(ctx: Ctx, path: str, scopes: Sequence[str] = (_CALLER,)) -> Any:
    return ctx["client"].get(f"{_base(ctx)}/{path}", headers=_headers(ctx, scopes))


def _task_path(ctx: Ctx) -> str:
    return (
        f"/api/v1/mcp/capability-view-refresh-tasks/{ctx['task_id']}"
        f"?workspace_id={ctx['workspace']}"
    )


def _poll_task(ctx: Ctx, expected: str) -> dict[str, Any]:
    deadline, last = time.monotonic() + 10.0, {}
    while time.monotonic() < deadline:
        response = ctx["client"].get(_task_path(ctx), headers=_headers(ctx))
        assert response.status_code == HTTPStatus.OK, response.text
        last = response.json()
        if last["status"] == expected:
            return last
        time.sleep(0.05)
    raise AssertionError(f"task did not reach {expected}: {last}")


def _revoke(ctx: Ctx, scopes: Sequence[str] = _PLATFORM_SCOPES) -> Any:
    path = f"/api/v1/mcp/capability-view-signing-keys/{ctx['key_id']}:revoke"
    return ctx["client"].post(path, json=_REVOKE_BODY, headers=_headers(ctx, scopes))


def _replay(ctx: Ctx) -> Any:
    path = f"/api/v1/mcp/capability-view-signing-keys/{ctx['key_id']}/events:replay"
    query = "?after_revision=0&limit=100"
    return ctx["client"].get(path + query, headers=_headers(ctx, _PLATFORM_SCOPES))


@given("a PostgreSQL server with identity, memory and mcp migration targets")
def postgres_server(appwire_postgres: harness.AppwirePostgres) -> None:
    assert appwire_postgres.port > 0


@when("the application starts with complete settings and injected refresh ports")
def start_with_injected_ports(stack: ExitStack, ctx: Ctx, appwire_settings: Settings) -> None:
    key_id = f"appwire-s5-key-{uuid.uuid4().hex}"
    private, public = _key_pair()
    ports = FakePorts(key_id, private)
    overrides = McpPortOverrides(discovery=ports, facts=ports, private_keys=ports)
    settings = appwire_settings()
    client = _start(ctx, stack, settings, overrides=overrides, key_id=key_id)
    ctx["private"] = private
    asyncio.run(_seed_signing_key(settings, key_id, public))
    assert client.get("/ready").status_code == HTTPStatus.OK


@when("the application starts with complete settings and default refresh ports")
def start_with_default_ports(stack: ExitStack, ctx: Ctx, appwire_settings: Settings) -> None:
    client = _start(ctx, stack, appwire_settings())
    private, public = _key_pair()
    ctx["private"] = private
    asyncio.run(_seed_signing_key(appwire_settings(), str(ctx["key_id"]), public))
    assert client.get("/ready").status_code == HTTPStatus.OK


@when("caller admin replaces the workspace bindings")
def replace_bindings(ctx: Ctx) -> None:
    response = ctx["client"].put(
        f"{_base(ctx)}/bindings", json=_BINDINGS_BODY, headers=_headers(ctx, _ADMIN_SCOPES)
    )
    assert response.status_code == HTTPStatus.OK, response.text
    assert response.json() == {"binding_count": 1}


@when("the caller refreshes capability snapshots with injected ports")
@when("the caller refreshes capability snapshots with default ports")
def refresh_snapshots(ctx: Ctx) -> None:
    headers = _headers(ctx) | {"If-Match": "0:0:0", "Idempotency-Key": uuid.uuid4().hex}
    response = ctx["client"].post(f"{_base(ctx)}/capability-snapshots:refresh", headers=headers)
    assert response.status_code == HTTPStatus.ACCEPTED, response.text
    body = response.json()
    assert body["status"] == "queued" and body["task_id"]
    ctx["task_id"] = body["task_id"]
    assert response.headers["Location"] == _task_path(ctx)


@then("the refresh task succeeds and publishes head and pinned view")
def refresh_succeeds(ctx: Ctx) -> None:
    task = _poll_task(ctx, "succeeded")
    assert task["snapshot_revision"] == 1 and task["error_code"] is None
    head = _get(ctx, "capability-view/head")
    assert head.status_code == HTTPStatus.OK, head.text
    head_body = head.json()
    for field in ("head_epoch", "snapshot_revision", "overlay_revision"):
        assert head_body[field] == 1
    key_id = ctx["key_id"]
    assert head_body["signing_key"] == {"key_id": key_id, "key_revision": 1, "state": "ACTIVE"}
    assert head_body["signature_valid"] is True and head_body["usable"] is True
    facts = head_body["control_facts"]
    assert set(facts["binding_control_revisions"].values()) == {1}
    assert facts["trust_view_revision"] == 1 and facts["health_revision"] == 1
    view = _get(ctx, "capability-view/1/1", _ADMIN_SCOPES)
    assert view.status_code == HTTPStatus.OK, view.text
    view_body = view.json()
    assert view_body["mapping_count"] == 1
    assert view_body["snapshot_revision"] == view_body["overlay_revision"] == 1
    mapping = view_body["mappings"][0]
    assert mapping["public_name"] == mapping["upstream_locator"] == _TOOL_LOCATOR
    assert mapping["capability_kind"] == "tool"
    assert mapping["route"]["available"] is True and mapping["route"]["reason"] is None
    caller_view = _get(ctx, "capability-view/1/1")
    assert caller_view.status_code == HTTPStatus.OK, caller_view.text
    assert caller_view.json()["mappings"][0]["upstream_locator"] is None


@when("a platform admin revokes the signing key")
def revoke_key(ctx: Ctx) -> None:
    response = _revoke(ctx)
    assert response.status_code == HTTPStatus.OK, response.text
    body = response.json()
    assert body["key_id"] == ctx["key_id"]
    assert (
        body["key_revision"] == _REVOKED_REVISION
        and body["state"] == "REVOKED"
        and body["event_id"]
    )


@then("the head reports the revoked key as unusable and event replay returns both revisions")
def revoked_head_and_replay(ctx: Ctx) -> None:
    head = _get(ctx, "capability-view/head")
    assert head.status_code == HTTPStatus.OK, head.text
    body = head.json()
    assert body["snapshot_revision"] == 1
    assert body["signing_key"] == {"key_id": ctx["key_id"], "key_revision": 1, "state": "REVOKED"}
    assert body["usable"] is False and body["signature_valid"] is False
    replay = _replay(ctx)
    assert replay.status_code == HTTPStatus.OK, replay.text
    replay_body = replay.json()
    assert replay_body["key_id"] == ctx["key_id"]
    events = replay_body["events"]
    assert [event["key_revision"] for event in events] == [1, _REVOKED_REVISION]
    assert [event["state"] for event in events] == ["ACTIVE", "REVOKED"]
    assert replay_body["next_after_revision"] == _REVOKED_REVISION
    settings = cast(AppSettings, ctx["settings"])
    private = cast(Mapping[str, object], ctx["private"])
    for response in (head, replay):
        assert settings.caller_scope_hmac_key.decode() not in response.text
        assert "local-only-password" not in response.text
        assert str(private["d"]) not in response.text


@then("the refresh task fails closed and management endpoints stay wired")
def default_fails_closed(ctx: Ctx) -> None:
    task = _poll_task(ctx, "failed")
    assert task["error_code"] == "refresh_dependency_unavailable"
    assert task["snapshot_revision"] is None
    head = _get(ctx, "capability-view/head")
    view = _get(ctx, "capability-view/1/1")
    for response in (head, view):
        assert response.status_code == HTTPStatus.NOT_FOUND
        assert response.json()["error"]["code"] == "capability_view_unavailable"
    replay = _replay(ctx)
    assert replay.status_code == HTTPStatus.OK, replay.text
    events = replay.json()["events"]
    assert [(event["key_revision"], event["state"]) for event in events] == [(1, "ACTIVE")]
    revoke = _revoke(ctx)
    assert revoke.status_code == HTTPStatus.OK, revoke.text
    assert revoke.json()["state"] == "REVOKED"
    for response in (head, view, replay, revoke):
        assert response.status_code != HTTPStatus.SERVICE_UNAVAILABLE


@then("unauthenticated and unauthorized management requests are rejected without leaking secrets")
def auth_rejections(ctx: Ctx) -> None:
    client = cast(TestClient, ctx["client"])
    settings = cast(AppSettings, ctx["settings"])
    bindings_url = f"{_base(ctx)}/bindings"
    token = _headers(ctx, _ADMIN_SCOPES)[mcp_auth.SCOPE_HEADER]
    head_part, payload_part, sig_part = token.split(".")
    tampered = f"{head_part}.{payload_part}.{'B' if sig_part[0] == 'A' else 'A'}{sig_part[1:]}"
    expired = mcp_auth.encode_scope_token(
        tenant_id=str(ctx["tenant"]),
        caller_id=str(ctx["caller"]),
        scopes=(_CALLER,),
        expires_at=datetime.now(UTC) - timedelta(seconds=1),
        key=settings.caller_scope_hmac_key,
    )
    unauthorized = [
        client.put(bindings_url, json=_BINDINGS_BODY),
        client.put(bindings_url, json=_BINDINGS_BODY, headers={mcp_auth.SCOPE_HEADER: tampered}),
        client.put(bindings_url, json=_BINDINGS_BODY, headers={mcp_auth.SCOPE_HEADER: expired}),
    ]
    forbidden = [
        client.put(bindings_url, json=_BINDINGS_BODY, headers=_headers(ctx)),
        _revoke(ctx, _ADMIN_SCOPES),
    ]
    mismatch = client.get(
        f"{_base(ctx, 'other_caller')}/capability-view/head", headers=_headers(ctx)
    )
    for response in unauthorized:
        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert response.json()["error"]["code"] == "authentication_required"
    for response in forbidden:
        assert response.status_code == HTTPStatus.FORBIDDEN
        assert response.json()["error"]["code"] == "permission_denied"
    assert mismatch.status_code == HTTPStatus.NOT_FOUND
    assert mismatch.json()["error"]["code"] == "caller_scope_mismatch"
    for response in (*unauthorized, *forbidden, mismatch):
        body = response.json()
        assert set(body) == {"error"} and set(body["error"]) == {"code", "message"}
        assert settings.caller_scope_hmac_key.decode() not in response.text
        assert "local-only-password" not in response.text
        assert "postgresql" not in response.text


scenarios("../../../features/appwire/mcp_wiring.feature")
