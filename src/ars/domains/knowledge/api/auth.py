"""知识域认证：复用 caller scope 令牌，派生 KnowledgePrincipal（含 owner 与 authz 摘要）。"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol, runtime_checkable

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ars.contracts.canonicalization import canonical_bytes
from ars.contracts.identity import task_owner_identity_digest
from ars.domains.knowledge.domain.errors import (
    ActorVerificationUnavailable,
    AuthenticationRequired,
    CallerScopeMismatch,
    CallerScopeUnavailable,
)
from ars.domains.knowledge.domain.scope import CallerScope
from ars.domains.mcp.api import errors as mcp_errors
from ars.domains.mcp.api.auth import (
    SCOPE_HEADER,
    AuthenticatedCallerScope,
    CallerScopeAuthenticator,
)
from ars.kernel.identity import (
    ActorContext,
    AuthenticatedCaller,
    CallerActorVerifier,
    DelegationEntry,
    IdentityVerificationError,
    SessionIdentity,
    VerifiedActor,
)
from ars.kernel.identity.errors import VerificationReason
from ars.kernel.identity.facts import (
    DelegationFact,
    IssuerScopeFact,
    SessionFact,
    SigningKeyFact,
)
from ars.kernel.identity.repository import IdentityRepository

ASSERTION_HEADER = "X-ARS-Actor-Assertion"
AUDIENCE = "ars://resource/knowledge"
WORKSPACE_ID = "knowledge"
DOMAIN = "knowledge"
PROVIDER_CONFIG_ID = "builtin-knowledge"
PROVIDER_REVISION = "1.0.0"
_CREDENTIAL_DOMAIN = b"knowledge-credential/v1"

__all__ = [
    "ASSERTION_HEADER",
    "AUDIENCE",
    "ActorVerifier",
    "KernelActorVerifier",
    "KnowledgePrincipal",
    "KnowledgeRequestAuthenticator",
    "SCOPE_HEADER",
    "SessionIdentityFacts",
    "WORKSPACE_ID",
    "credential_generation_digest",
]


@dataclass(frozen=True, slots=True)
class KnowledgePrincipal:
    """已认证的调用主体：caller 边界、令牌 scope、已验证 actor 与两个长期/请求级摘要。"""

    caller: CallerScope
    scopes: frozenset[str]
    actor: ActorContext
    authz_context_hash: str
    owner_digest: str


@runtime_checkable
class ActorVerifier(Protocol):
    async def verify(
        self, assertion_jws: str | None, caller: AuthenticatedCaller, *, now: datetime
    ) -> VerifiedActor: ...


class _NoFacts:
    """未配置事实源：任何事实查询都由 kernel 归类为事实源失败；CALLER_ONLY 路径不会触碰它。"""

    async def get_signing_key(
        self, caller: AuthenticatedCaller, issuer: str, kid: str
    ) -> SigningKeyFact | None:
        del caller, issuer, kid
        raise IdentityVerificationError(VerificationReason.FACT_SOURCE_FAILED)

    async def get_session(
        self, caller: AuthenticatedCaller, session: SessionIdentity
    ) -> SessionFact | None:
        del caller, session
        raise IdentityVerificationError(VerificationReason.FACT_SOURCE_FAILED)

    async def get_delegation(
        self, caller: AuthenticatedCaller, entry: DelegationEntry
    ) -> DelegationFact | None:
        del caller, entry
        raise IdentityVerificationError(VerificationReason.FACT_SOURCE_FAILED)

    async def get_issuer_scopes(
        self, caller: AuthenticatedCaller, issuer: str
    ) -> IssuerScopeFact | None:
        del caller, issuer
        raise IdentityVerificationError(VerificationReason.FACT_SOURCE_FAILED)


class SessionIdentityFacts:
    """IdentityRepository 绑定单个 AsyncSession；本适配器让每次事实查询各自开启 session。"""

    def __init__(self, factory: async_sessionmaker[AsyncSession]) -> None:
        self._factory = factory

    async def get_signing_key(
        self, caller: AuthenticatedCaller, issuer: str, kid: str
    ) -> SigningKeyFact | None:
        async with self._factory() as session:
            return await IdentityRepository(session).get_signing_key(caller, issuer, kid)

    async def get_session(
        self, caller: AuthenticatedCaller, session: SessionIdentity
    ) -> SessionFact | None:
        async with self._factory() as db_session:
            return await IdentityRepository(db_session).get_session(caller, session)

    async def get_delegation(
        self, caller: AuthenticatedCaller, entry: DelegationEntry
    ) -> DelegationFact | None:
        async with self._factory() as session:
            return await IdentityRepository(session).get_delegation(caller, entry)

    async def get_issuer_scopes(
        self, caller: AuthenticatedCaller, issuer: str
    ) -> IssuerScopeFact | None:
        async with self._factory() as session:
            return await IdentityRepository(session).get_issuer_scopes(caller, issuer)


class KernelActorVerifier:
    """固定 audience 与 workspace 的 kernel CallerActorVerifier 包装；验证失败统一为 401。"""

    def __init__(
        self,
        verifier: CallerActorVerifier,
        *,
        audience: str = AUDIENCE,
        workspace_id: str = WORKSPACE_ID,
    ) -> None:
        self._verifier = verifier
        self._audience = audience
        self._workspace_id = workspace_id

    @classmethod
    def from_factory(
        cls, factory: async_sessionmaker[AsyncSession], *, audience: str = AUDIENCE
    ) -> KernelActorVerifier:
        return cls(CallerActorVerifier(SessionIdentityFacts(factory)), audience=audience)

    async def verify(
        self, assertion_jws: str | None, caller: AuthenticatedCaller, *, now: datetime
    ) -> VerifiedActor:
        try:
            return await self._verifier.verify(
                assertion_jws, caller, self._audience, self._workspace_id, now=now
            )
        except IdentityVerificationError:
            raise AuthenticationRequired() from None


_CALLER_ONLY = KernelActorVerifier(CallerActorVerifier(_NoFacts()))


@dataclass(frozen=True, slots=True)
class KnowledgeRequestAuthenticator:
    """X-ARS-Caller-Scope 必填；X-ARS-Actor-Assertion 可选，缺失即 CALLER_ONLY。"""

    scopes: CallerScopeAuthenticator
    actor_verifier: ActorVerifier | None = None

    async def authenticate(
        self, *, scope_header: str | None, assertion_header: str | None, caller_id: str | None
    ) -> KnowledgePrincipal:
        token = self._scope_token(scope_header)
        if self.actor_verifier is None and assertion_header is not None:
            raise ActorVerificationUnavailable()
        verifier = self.actor_verifier if self.actor_verifier is not None else _CALLER_ONLY
        if caller_id is not None and token.caller_id != caller_id:
            raise CallerScopeMismatch()
        caller = AuthenticatedCaller(
            tenant_id=token.tenant_id,
            caller_id=token.caller_id,
            client_id=token.caller_id,
            scopes=tuple(sorted(token.scopes)),
            credential_generation_digest=credential_generation_digest(scope_header),
            not_after=token.expires_at,
        )
        actor = await verifier.verify(assertion_header, caller, now=self.scopes.clock())
        return KnowledgePrincipal(
            caller=CallerScope(tenant_id=token.tenant_id, caller_id=token.caller_id),
            scopes=token.scopes,
            actor=actor.actor_context,
            authz_context_hash=actor.authorization_context_digest,
            owner_digest=task_owner_identity_digest(
                actor.owner_for(DOMAIN, PROVIDER_CONFIG_ID, PROVIDER_REVISION).to_mapping()
            ),
        )

    def _scope_token(self, header: str | None) -> AuthenticatedCallerScope:
        if header is None:
            raise AuthenticationRequired(f"{SCOPE_HEADER} is required")
        try:
            return self.scopes.authenticate(header)
        except mcp_errors.AuthenticationRequired as error:
            raise AuthenticationRequired(error.detail) from None
        except mcp_errors.CallerScopeUnavailable as error:
            raise CallerScopeUnavailable(error.detail) from None


def credential_generation_digest(raw_header: str | None) -> str:
    """令牌原文只进入单向摘要，绝不进入日志、视图或事件。"""

    if raw_header is None:
        raise AuthenticationRequired(f"{SCOPE_HEADER} is required")
    preimage = _CREDENTIAL_DOMAIN + canonical_bytes({"token": raw_header})
    return f"sha256:{hashlib.sha256(preimage).hexdigest()}"
