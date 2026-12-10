"""API 层单元：认证事实源分支、依赖回退、请求模型校验器与路由内部分支。"""

from __future__ import annotations

import asyncio
import json
from datetime import timedelta
from http import HTTPStatus
from typing import Any, cast

import pytest
from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.testclient import TestClient
from memory.manual.runtime import MemoryPostgres
from memory.manual.support import (
    HMAC_KEY,
    NOW,
    SCOPE_HEADER,
    ApiHarness,
    actor_principal,
    api_headers,
    api_token,
    build_api_harness,
    make_identity,
)
from pydantic import ValidationError

from ars.domains.mcp.api import errors as mcp_errors
from ars.domains.mcp.api.auth import CallerScopeAuthenticator
from ars.domains.memory.api import router
from ars.domains.memory.api.auth import (
    KernelActorVerifier,
    MemoryRequestAuthenticator,
    SessionIdentityFacts,
    _NoFacts,
    credential_generation_digest,
)
from ars.domains.memory.api.dependencies import _clock, require_idempotency_key
from ars.domains.memory.api.errors import problem_response, request_id, validation_details
from ars.domains.memory.api.router import _provided
from ars.domains.memory.api.schemas import (
    ItemCreateIn,
    ItemPatchIn,
    ProvenanceIn,
    SearchIn,
)
from ars.domains.memory.application.access import require_scopes
from ars.domains.memory.application.item_commands import UNSET
from ars.domains.memory.domain.errors import (
    AuthenticationRequired,
    CallerScopeUnavailable,
    IdempotencyKeyRequired,
    InvalidRequest,
    PermissionDenied,
    SpaceUnavailable,
)
from ars.kernel.identity import (
    AuthenticatedCaller,
    CallerActorVerifier,
    DelegationEntry,
    IdentityVerificationError,
    SessionIdentity,
    VerificationReason,
)
from ars.kernel.identity.repository import IdentityRepositoryUnavailable

BASE = "/api/v1/callers/caller-a"
DIGEST = "sha256:" + "a" * 64
DELEGATION = DelegationEntry(
    grant_ref="grant-1",
    issuer="https://issuer.example",
    subject="actor-a",
    audience="ars://resource/memory",
    scope_digest=DIGEST,
    expires_at=NOW + timedelta(hours=1),
)


def _caller() -> AuthenticatedCaller:
    return AuthenticatedCaller(
        tenant_id="tenant-1",
        caller_id="caller-a",
        client_id="caller-a",
        scopes=("memory:caller",),
        credential_generation_digest=DIGEST,
        not_after=NOW + timedelta(hours=1),
    )


@pytest.mark.asyncio
async def test_no_facts_fails_closed_on_every_lookup() -> None:
    facts = _NoFacts()
    caller = _caller()
    lookups = (
        facts.get_signing_key(caller, "https://issuer.example", "key-1"),
        facts.get_session(caller, SessionIdentity("https://issuer.example", "session-a", "1")),
        facts.get_delegation(caller, DELEGATION),
        facts.get_issuer_scopes(caller, "https://issuer.example"),
    )
    for lookup in lookups:
        with pytest.raises(IdentityVerificationError) as caught:
            await lookup
        assert caught.value.reason is VerificationReason.FACT_SOURCE_FAILED


@pytest.mark.asyncio
async def test_verifier_without_facts_rejects_assertions_as_401() -> None:
    identity = make_identity()
    with pytest.raises(AuthenticationRequired):
        await KernelActorVerifier(CallerActorVerifier(_NoFacts())).verify(
            identity.assertion, _caller(), now=NOW
        )
    failing = identity.fact_source
    failing.failure = RuntimeError("database password leaked-123")
    with pytest.raises(AuthenticationRequired) as caught:
        await KernelActorVerifier(CallerActorVerifier(failing)).verify(
            identity.assertion, _caller(), now=NOW
        )
    assert "leaked-123" not in str(caught.value)


@pytest.mark.asyncio
async def test_verifier_from_factory_without_database_fails_closed() -> None:
    verifier = KernelActorVerifier.from_factory(cast(Any, None))
    with pytest.raises(AuthenticationRequired):
        await verifier.verify("assertion", _caller(), now=NOW)


@pytest.mark.asyncio
async def test_session_identity_facts_open_session_per_lookup(
    memory_postgres: MemoryPostgres,
) -> None:
    facts = SessionIdentityFacts(memory_postgres.app_factory)
    caller = _caller()
    lookups = (
        facts.get_signing_key(caller, "https://issuer.example", "key-1"),
        facts.get_session(caller, SessionIdentity("https://issuer.example", "session-a", "1")),
        facts.get_delegation(caller, DELEGATION),
        facts.get_issuer_scopes(caller, "https://issuer.example"),
    )
    for lookup in lookups:
        with pytest.raises(IdentityRepositoryUnavailable):
            await lookup


def test_credential_digest_requires_header_and_is_deterministic() -> None:
    with pytest.raises(AuthenticationRequired):
        credential_generation_digest(None)
    assert credential_generation_digest("v1.a.b") == credential_generation_digest("v1.a.b")
    assert credential_generation_digest("v1.a.b").startswith("sha256:")


@pytest.mark.asyncio
async def test_request_authenticator_translates_scope_token_errors() -> None:
    scopes = CallerScopeAuthenticator(key=HMAC_KEY, clock=lambda: NOW)
    authenticator = MemoryRequestAuthenticator(scopes=scopes)
    with pytest.raises(AuthenticationRequired):
        await authenticator.authenticate(scope_header=None, assertion_header=None, caller_id=None)
    with pytest.raises(AuthenticationRequired):
        await authenticator.authenticate(scope_header="bad", assertion_header=None, caller_id=None)

    class Unavailable:
        def authenticate(self, header: str) -> Any:
            raise mcp_errors.CallerScopeUnavailable("key missing")

    unavailable = MemoryRequestAuthenticator(scopes=cast(Any, Unavailable()))
    with pytest.raises(CallerScopeUnavailable):
        await unavailable.authenticate(scope_header="v1.a.b", assertion_header=None, caller_id=None)


def test_require_scopes_denies_without_leaking_which_scope() -> None:
    principal = asyncio.run(actor_principal(make_identity()))
    with pytest.raises(PermissionDenied):
        require_scopes(principal, "memory:caller", "memory:admin", "memory:other")


def test_require_idempotency_key_rejects_missing_and_malformed() -> None:
    with pytest.raises(IdempotencyKeyRequired):
        require_idempotency_key(None)
    with pytest.raises(InvalidRequest):
        require_idempotency_key("bad key")
    assert require_idempotency_key("ok.key:1") == "ok.key:1"


def test_request_id_and_validation_details_are_sanitized() -> None:
    assert request_id("req-1") == "req-1"
    assert request_id("bad id") != "bad id"
    assert request_id(None) != request_id(None)
    error = RequestValidationError(
        [
            {
                "type": "value_error",
                "loc": ("body", "content"),
                "msg": "Value error, bad content secret-sentinel",
                "input": "secret-sentinel",
            },
            {"type": "bad type!", "loc": "not-a-tuple", "msg": "", "input": "x"},
        ]
    )
    details = validation_details(error)
    assert details[0]["field"] == "content"
    assert details[0]["code"] == "value_error"
    assert "secret-sentinel" in str(details[0]["message"])
    assert "input" not in details[0]
    assert details[1]["code"] == "invalid"
    assert details[1]["message"] == "invalid value"


def test_problem_response_shape_and_provided_helper() -> None:
    response = problem_response(SpaceUnavailable("details-sentinel"), request_id="req-1")
    assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE
    body = cast(dict[str, Any], json.loads(cast(bytes, response.body)))
    assert body["code"] == "space_unavailable"
    assert body["retryable"] is True
    assert body["detail"] == "details-sentinel"
    with pytest.raises(InvalidRequest, match="content must not be null"):
        _provided(None, "content", {"content"})
    assert _provided(1, "importance", set()) is UNSET
    assert _clock().tzinfo is not None


def test_schema_validators_reject_invalid_shapes() -> None:
    base_item = {
        "space_id": "space-1",
        "kind": "semantic",
        "content": "正文",
        "valid_from": "2026-12-05T12:00:00Z",
        "valid_until": None,
        "importance": 1,
        "provenance": [],
    }
    with pytest.raises(ValidationError, match="timezone-aware"):
        ItemCreateIn.model_validate({**base_item, "valid_from": "2026-12-05T12:00:00"})
    with pytest.raises(ValidationError, match="valid_until must be after valid_from"):
        ItemCreateIn.model_validate({**base_item, "valid_until": "2026-12-05T11:00:00Z"})
    with pytest.raises(ValidationError, match="episode_id must be set exactly"):
        ProvenanceIn(source_kind="episode", source_ref="chat://1", episode_id=None)
    with pytest.raises(ValidationError, match="episode_id must be set exactly"):
        ProvenanceIn(
            source_kind="document",
            source_ref="doc://1",
            episode_id="00000000-0000-0000-0000-000000000001",
        )
    patch_base = {"expected_revision": 1, "reason": "manual"}
    with pytest.raises(ValidationError, match="at least one of content"):
        ItemPatchIn.model_validate(patch_base)
    with pytest.raises(ValidationError, match="content must not be null"):
        ItemPatchIn.model_validate({**patch_base, "content": None})
    with pytest.raises(ValidationError, match="valid_from must not be null"):
        ItemPatchIn.model_validate({**patch_base, "valid_from": None})
    with pytest.raises(ValidationError, match="importance must not be null"):
        ItemPatchIn.model_validate({**patch_base, "importance": None})
    search_base = {
        "space_id": "space-1",
        "as_of": None,
        "valid_only": False,
        "top_k": 10,
        "query": None,
        "kind": None,
        "user": None,
        "agent": None,
        "session": None,
    }
    with pytest.raises(ValidationError, match="query must not be blank"):
        SearchIn.model_validate({**search_base, "query": "  "})
    with pytest.raises(ValidationError, match="as_of must be set exactly"):
        SearchIn.model_validate({**search_base, "valid_only": True})
    with pytest.raises(ValidationError, match="must not be blank"):
        SearchIn.model_validate({**search_base, "user": {"issuer": " ", "subject": "u"}})


@pytest.fixture
def harness(memory_postgres: MemoryPostgres, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setenv("ARS_CALLER_SCOPE_HMAC_KEY", HMAC_KEY.decode())
    return build_api_harness(memory_postgres)


def test_authenticator_falls_back_to_environment_and_caches_itself(
    memory_postgres: MemoryPostgres, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ARS_CALLER_SCOPE_HMAC_KEY", HMAC_KEY.decode())
    app = FastAPI()
    app.include_router(router)
    app.state.memory_services = build_api_harness(memory_postgres).services
    with TestClient(app) as client:
        # 环境变量回退路径使用真实时钟，令牌时效必须与 _clock 同源。
        headers = {SCOPE_HEADER: api_token(expires_at=_clock() + timedelta(hours=1))}
        first = client.get(f"{BASE}/memory-spaces/space-1", headers=headers)
        assert first.status_code == HTTPStatus.NOT_FOUND
        assert getattr(app.state, "memory_caller_scope_authenticator", None) is not None
        second = client.get(f"{BASE}/memory-spaces/space-1", headers=headers)
        assert second.status_code == HTTPStatus.NOT_FOUND


def test_missing_environment_key_is_service_unavailable(
    memory_postgres: MemoryPostgres, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ARS_CALLER_SCOPE_HMAC_KEY", raising=False)
    app = FastAPI()
    app.include_router(router)
    app.state.memory_services = build_api_harness(memory_postgres).services
    monkeypatch.delattr(app.state, "memory_caller_scope_authenticator", raising=False)
    with TestClient(app) as client:
        response = client.get(f"{BASE}/memory-spaces/space-1", headers=api_headers())
        assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE
        assert response.json()["code"] == "caller_scope_unavailable"


def test_invalid_idempotency_key_is_rejected_before_service(harness: ApiHarness) -> None:
    with harness.client:
        response = harness.client.post(
            f"{BASE}/memory-spaces",
            headers={**api_headers(), "Idempotency-Key": "bad key"},
            json={"space_id": "space-1", "retention_days": None},
        )
        assert response.status_code == HTTPStatus.UNPROCESSABLE_ENTITY
        body = response.json()
        assert body["code"] == "invalid_request"
        assert body["retryable"] is False
