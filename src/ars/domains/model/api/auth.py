"""模型域认证：复用 caller scope 令牌派生 ModelPrincipal（caller 边界、scope 与凭据摘要）。

原生路径不读取 X-ARS-Actor-Assertion：调用身份只来自令牌，路径 caller 必须与令牌一致。
令牌原文只进入单向摘要，绝不进入日志、视图或事件。
"""

from __future__ import annotations

from dataclasses import dataclass

from ars.domains.mcp.api import errors as mcp_errors
from ars.domains.mcp.api.auth import (
    SCOPE_HEADER,
    AuthenticatedCallerScope,
    CallerScopeAuthenticator,
)
from ars.domains.model.domain.errors import AuthenticationRequired, CallerScopeMismatch
from ars.domains.model.domain.models import DIGEST
from ars.domains.model.domain.scope import CallerScope, credential_digest

__all__ = ["SCOPE_HEADER", "ModelPrincipal", "ModelRequestAuthenticator"]


@dataclass(frozen=True, slots=True, kw_only=True)
class ModelPrincipal:
    """已认证的调用主体：RLS 边界、令牌 scope 与凭据摘要（幂等键空间的一部分）。"""

    caller: CallerScope
    scopes: frozenset[str]
    principal_digest: str

    def __post_init__(self) -> None:
        if not isinstance(self.caller, CallerScope):
            raise TypeError("caller must be a CallerScope")
        if (
            not isinstance(self.scopes, frozenset)
            or not self.scopes
            or any(not isinstance(scope, str) or not scope for scope in self.scopes)
        ):
            raise ValueError("scopes must be a frozenset of non-empty strings")
        if (
            not isinstance(self.principal_digest, str)
            or DIGEST.fullmatch(self.principal_digest) is None
        ):
            raise ValueError("principal_digest must be a sha256 digest")


@dataclass(frozen=True, slots=True, kw_only=True)
class ModelRequestAuthenticator:
    """X-ARS-Caller-Scope（或 Bearer 携带的同一令牌）必填；caller_id 给定时必须与令牌一致。"""

    scopes: CallerScopeAuthenticator

    async def authenticate(
        self, *, scope_header: str | None, caller_id: str | None
    ) -> ModelPrincipal:
        if scope_header is None:
            raise AuthenticationRequired(f"{SCOPE_HEADER} is required")
        try:
            token: AuthenticatedCallerScope = self.scopes.authenticate(scope_header)
        except mcp_errors.AuthenticationRequired as error:
            raise AuthenticationRequired(error.detail) from None
        if caller_id is not None and token.caller_id != caller_id:
            raise CallerScopeMismatch()
        return ModelPrincipal(
            caller=CallerScope(tenant_id=token.tenant_id, caller_id=token.caller_id),
            scopes=token.scopes,
            principal_digest=credential_digest(scope_header),
        )
