"""记忆域认证：复用 caller scope 令牌，派生 MemoryPrincipal（含 owner 与 authz 摘要）。"""

from __future__ import annotations

import hashlib
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol, runtime_checkable

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ars.contracts.canonicalization import canonical_bytes
from ars.contracts.identity import task_owner_identity_digest
from ars.domains.mcp.api import errors as mcp_errors
from ars.domains.mcp.api.auth import (
    SCOPE_HEADER,
    AuthenticatedCallerScope,
    CallerScopeAuthenticator,
)
from ars.domains.memory.application.access import MEMORY_ADMIN_SCOPE, MEMORY_SCOPE
from ars.domains.memory.domain.errors import (
    ActorVerificationUnavailable,
    AuthenticationRequired,
    CallerScopeMismatch,
    CallerScopeUnavailable,
)
from ars.domains.memory.domain.scope import CallerScope
from ars.kernel.identity import (
    ActorContext,
    AuthenticatedCaller,
    CallerActorVerifier,
    DelegationEntry,
    IdentityVerificationError,
    SessionIdentity,
    TaskOwnerIdentity,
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
AUDIENCE = "ars://resource/memory"
WORKSPACE_ID = "memory"
DOMAIN = "memory"
PROVIDER_CONFIG_ID = "builtin-memory"
PROVIDER_REVISION = "1.0.0"
_CREDENTIAL_DOMAIN = b"memory-credential/v1"

__all__ = [
    "ASSERTION_HEADER",
    "AUDIENCE",
    "MEMORY_ADMIN_SCOPE",
    "MEMORY_SCOPE",
    "SCOPE_HEADER",
    "WORKSPACE_ID",
    "ActorVerifier",
    "KernelActorVerifier",
    "MemoryPrincipal",
    "MemoryRequestAuthenticator",
    "SessionIdentityFacts",
    "credential_generation_digest",
]


@dataclass(frozen=True, slots=True)
class MemoryPrincipal:
    """已认证调用主体：稳定 caller/owner 事实与不保存原文令牌的两个摘要。"""

    caller: CallerScope
    scopes: frozenset[str]
    effective_scopes: tuple[str, ...]
    actor: ActorContext
    authenticated_caller: AuthenticatedCaller
    owner_identity: TaskOwnerIdentity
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
        raise IdentityVerificationError(VerificationReason.FACT_SOURCE_FAILED)

    async def get_session(
        self, caller: AuthenticatedCaller, session: SessionIdentity
    ) -> SessionFact | None:
        raise IdentityVerificationError(VerificationReason.FACT_SOURCE_FAILED)

    async def get_delegation(
        self, caller: AuthenticatedCaller, entry: DelegationEntry
    ) -> DelegationFact | None:
        raise IdentityVerificationError(VerificationReason.FACT_SOURCE_FAILED)

    async def get_issuer_scopes(
        self, caller: AuthenticatedCaller, issuer: str
    ) -> IssuerScopeFact | None:
        raise IdentityVerificationError(VerificationReason.FACT_SOURCE_FAILED)


class SessionIdentityFacts:
    """每次事实查询在设置 GUC 的事务内各自开启 session 并委托 IdentityRepository。"""

    def __init__(self, factory: async_sessionmaker[AsyncSession]) -> None:
        self._factory = factory

    async def _read[T](
        self, caller: AuthenticatedCaller, lookup: Callable[[IdentityRepository], Awaitable[T]]
    ) -> T:
        async with self._factory() as session, session.begin():
            await session.execute(
                text(
                    "SELECT set_config('app.tenant_id', :tenant_id, true), "
                    "set_config('app.caller_id', :caller_id, true)"
                ),
                {"tenant_id": caller.tenant_id, "caller_id": caller.caller_id},
            )
            return await lookup(IdentityRepository(session))

    async def get_signing_key(
        self, caller: AuthenticatedCaller, issuer: str, kid: str
    ) -> SigningKeyFact | None:
        return await self._read(caller, lambda repo: repo.get_signing_key(caller, issuer, kid))

    async def get_session(
        self, caller: AuthenticatedCaller, session: SessionIdentity
    ) -> SessionFact | None:
        return await self._read(caller, lambda repo: repo.get_session(caller, session))

    async def get_delegation(
        self, caller: AuthenticatedCaller, entry: DelegationEntry
    ) -> DelegationFact | None:
        return await self._read(caller, lambda repo: repo.get_delegation(caller, entry))

    async def get_issuer_scopes(
        self, caller: AuthenticatedCaller, issuer: str
    ) -> IssuerScopeFact | None:
        return await self._read(caller, lambda repo: repo.get_issuer_scopes(caller, issuer))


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
class MemoryRequestAuthenticator:
    """X-ARS-Caller-Scope 必填；X-ARS-Actor-Assertion 可选，缺失即 CALLER_ONLY。"""

    scopes: CallerScopeAuthenticator
    actor_verifier: ActorVerifier | None = None

    async def authenticate(
        self, *, scope_header: str | None, assertion_header: str | None, caller_id: str | None
    ) -> MemoryPrincipal:
        token = self._scope_token(scope_header)
        # 规格 §7.1：无 assertion 即 CALLER_ONLY；带 assertion 却无 verifier 才 503。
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
        owner_identity = actor.owner_for(DOMAIN, PROVIDER_CONFIG_ID, PROVIDER_REVISION)
        return MemoryPrincipal(
            caller=CallerScope(tenant_id=token.tenant_id, caller_id=token.caller_id),
            scopes=token.scopes,
            effective_scopes=actor.effective_scopes,
            actor=actor.actor_context,
            authenticated_caller=caller,
            owner_identity=owner_identity,
            authz_context_hash=actor.authorization_context_digest,
            owner_digest=task_owner_identity_digest(owner_identity.to_mapping()),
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
