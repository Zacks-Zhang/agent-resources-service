"""API 层单元：认证容器的失败分支、环境变量认证器回退、scope 校验与 problem 字段定位。"""

from __future__ import annotations

from datetime import UTC, datetime
from http import HTTPStatus
from typing import Any, cast

import pytest
from knowledge.text.api_steps import base, expect_problem
from knowledge.text.fakes import authenticated_caller, snapshot_factory
from knowledge.text.harness import build_api_harness
from knowledge.text.principals import caller_only_principal
from knowledge.text.runtime import KnowledgePostgres
from knowledge.text.support import HMAC_KEY, NOW, api_headers

from ars.domains.knowledge.api import dependencies
from ars.domains.knowledge.api import errors as api_errors
from ars.domains.knowledge.api.auth import (
    _CALLER_ONLY,
    KnowledgeRequestAuthenticator,
    SessionIdentityFacts,
    _NoFacts,
    credential_generation_digest,
)
from ars.domains.knowledge.application.access import require_scopes
from ars.domains.knowledge.domain.errors import (
    ActorVerificationUnavailable,
    AuthenticationRequired,
    CallerScopeUnavailable,
    PermissionDenied,
)
from ars.domains.mcp.api import errors as mcp_errors
from ars.domains.mcp.api.auth import CallerScopeAuthenticator
from ars.kernel.identity import DelegationEntry, IdentityVerificationError, SessionIdentity
from ars.kernel.identity.errors import VerificationReason

pytestmark = pytest.mark.asyncio

CALLER_ID = "caller-a"
ISSUER = "https://issuer.example"
DIGEST_LENGTH = 71
CALLER = authenticated_caller()
ARGUMENTS: dict[str, tuple[Any, ...]] = {
    "get_signing_key": (CALLER, ISSUER, "key-1"),
    "get_session": (CALLER, SessionIdentity(ISSUER, "session-1", "1")),
    "get_delegation": (
        CALLER,
        DelegationEntry(
            "grant-1", ISSUER, "subject", "ars://resource/knowledge", "sha256:" + "0" * 64, NOW
        ),
    ),
    "get_issuer_scopes": (CALLER, ISSUER),
}


@pytest.mark.parametrize("name", sorted(ARGUMENTS))
async def test_no_facts_source_fails_closed_for_every_query(name: str) -> None:
    """未配置事实源时任何事实查询都由 kernel 归类为 FACT_SOURCE_FAILED。"""

    with pytest.raises(IdentityVerificationError) as raised:
        await getattr(_NoFacts(), name)(*ARGUMENTS[name])
    assert raised.value.reason is VerificationReason.FACT_SOURCE_FAILED
    assert _CALLER_ONLY is not None


@pytest.mark.parametrize("name", sorted(ARGUMENTS))
async def test_session_identity_facts_return_none_for_an_empty_snapshot(name: str) -> None:
    """每次事实查询各自打开 session；空快照下四个查询都返回 None。"""

    facts = SessionIdentityFacts(snapshot_factory())
    assert await getattr(facts, name)(*ARGUMENTS[name]) is None


async def test_caller_only_verifier_never_touches_facts() -> None:
    authenticator = KnowledgeRequestAuthenticator(
        scopes=CallerScopeAuthenticator(key=HMAC_KEY, clock=lambda: datetime.now(UTC)),
        actor_verifier=_CALLER_ONLY,
    )
    principal = await authenticator.authenticate(
        scope_header=api_headers()["X-ARS-Caller-Scope"],
        assertion_header=None,
        caller_id=CALLER_ID,
    )
    assert principal.caller.caller_id == CALLER_ID
    with pytest.raises(ActorVerificationUnavailable):
        await KnowledgeRequestAuthenticator(
            scopes=CallerScopeAuthenticator(key=HMAC_KEY, clock=lambda: datetime.now(UTC))
        ).authenticate(
            scope_header=api_headers()["X-ARS-Caller-Scope"],
            assertion_header="assertion",
            caller_id=CALLER_ID,
        )


class RaisingScopes:
    def __init__(self, error: Exception) -> None:
        self.error = error
        self.clock = lambda: datetime.now(UTC)

    def authenticate(self, header: str) -> Any:
        raise self.error


@pytest.mark.parametrize(
    ("error", "expected", "status"),
    [
        (mcp_errors.AuthenticationRequired("bad"), AuthenticationRequired, HTTPStatus.UNAUTHORIZED),
        (
            mcp_errors.CallerScopeUnavailable("missing"),
            CallerScopeUnavailable,
            HTTPStatus.SERVICE_UNAVAILABLE,
        ),
    ],
)
async def test_scope_token_errors_map_to_knowledge_problems(
    error: Exception, expected: type[Any], status: HTTPStatus
) -> None:
    """mcp 域的令牌错误映射为知识域同名错误，HTTP 语义保持 401/503。"""

    authenticator = KnowledgeRequestAuthenticator(scopes=cast(Any, RaisingScopes(error)))
    with pytest.raises(expected) as raised:
        await authenticator.authenticate(
            scope_header="v1.e30.a", assertion_header=None, caller_id=None
        )
    assert raised.value.status_code == status


def test_credential_digest_requires_a_token_and_is_one_way() -> None:
    with pytest.raises(AuthenticationRequired):
        credential_generation_digest(None)
    first = credential_generation_digest("token-a")
    assert first.startswith("sha256:") and len(first) == DIGEST_LENGTH
    assert first != credential_generation_digest("token-b")


async def test_environment_authenticator_fallback_and_missing_key(
    knowledge_postgres: KnowledgePostgres, monkeypatch: pytest.MonkeyPatch
) -> None:
    harness = build_api_harness(knowledge_postgres)
    delattr(harness.app.state, "knowledge_caller_scope_authenticator")
    monkeypatch.setenv("ARS_CALLER_SCOPE_HMAC_KEY", HMAC_KEY.decode())
    monkeypatch.delenv("ARS_CALLER_SCOPE_HMAC_KEY")
    with harness.client:
        missing = harness.client.get(f"{base()}/knowledge-capabilities", headers=api_headers())
    expect_problem(missing, HTTPStatus.SERVICE_UNAVAILABLE, "caller_scope_unavailable")
    assert dependencies._clock().tzinfo is not None
    with pytest.raises(CallerScopeUnavailable):
        dependencies._environment_authenticator()
    monkeypatch.setenv("ARS_CALLER_SCOPE_HMAC_KEY", HMAC_KEY.decode())
    assert dependencies._environment_authenticator().key == HMAC_KEY
    with harness.client:
        ok = harness.client.get(f"{base()}/knowledge-capabilities", headers=api_headers())
    assert ok.status_code == HTTPStatus.OK
    assert harness.app.state.knowledge_caller_scope_authenticator.key == HMAC_KEY


async def test_require_scopes_denies_missing_admin_scope() -> None:
    principal = await caller_only_principal(scopes=frozenset({"knowledge:caller"}))
    require_scopes(principal, "knowledge:caller")
    with pytest.raises(PermissionDenied) as raised:
        require_scopes(principal, "knowledge:caller", "knowledge:admin")
    assert raised.value.status_code == HTTPStatus.FORBIDDEN


def test_problem_field_locators_drop_body_and_keep_nested_path() -> None:
    assert api_errors._field("body") == ""
    assert (
        api_errors._field(("body", "retrieval", 0, "default_top_k")) == "retrieval.0.default_top_k"
    )
