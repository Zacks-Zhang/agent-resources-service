"""记忆 API 的 FastAPI 依赖：服务容器、认证主体、scope 与 Idempotency-Key 校验。"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

from fastapi import Depends, Header, Path, Request

from ars.domains.mcp.api import errors as mcp_errors
from ars.domains.mcp.api.auth import SCOPE_HEADER, CallerScopeAuthenticator
from ars.domains.memory.api.auth import (
    ASSERTION_HEADER,
    MemoryPrincipal,
    MemoryRequestAuthenticator,
)
from ars.domains.memory.api.schemas import ResolveIn
from ars.domains.memory.application.access import MEMORY_ADMIN_SCOPE, MEMORY_SCOPE
from ars.domains.memory.application.item_commands import RevisionResolve
from ars.domains.memory.application.services import MemoryServices
from ars.domains.memory.domain.enums import Resolution
from ars.domains.memory.domain.errors import (
    CallerScopeUnavailable,
    IdempotencyKeyRequired,
    InvalidRequest,
    PermissionDenied,
    SpaceUnavailable,
)

IDENTIFIER_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$"
_IDEMPOTENCY_KEY = re.compile(r"[A-Za-z0-9._:-]{1,255}")


def _clock() -> datetime:
    return datetime.now(UTC)


def _environment_authenticator() -> CallerScopeAuthenticator:
    """环境变量缺失/过短时 mcp 域抛 CallerScopeUnavailable，转为 memory 域同名错误（503）。"""

    try:
        return CallerScopeAuthenticator.from_environment(_clock)
    except mcp_errors.CallerScopeUnavailable as error:
        raise CallerScopeUnavailable(error.detail) from None


def services(request: Request) -> MemoryServices:
    """服务容器缺失即 503 space_unavailable（可重试）。"""

    found: MemoryServices | None = getattr(request.app.state, "memory_services", None)
    if found is None:
        raise SpaceUnavailable()
    return found


def authenticator(request: Request) -> MemoryRequestAuthenticator:
    scopes: CallerScopeAuthenticator | None = getattr(
        request.app.state, "memory_caller_scope_authenticator", None
    )
    if scopes is None:
        scopes = _environment_authenticator()
        request.app.state.memory_caller_scope_authenticator = scopes
    return MemoryRequestAuthenticator(
        scopes=scopes, actor_verifier=services(request).actor_verifier
    )


async def authenticate(request: Request, caller_id: str) -> MemoryPrincipal:
    return await authenticator(request).authenticate(
        scope_header=request.headers.get(SCOPE_HEADER),
        assertion_header=request.headers.get(ASSERTION_HEADER),
        caller_id=caller_id,
    )


async def require_caller(
    request: Request, caller_id: Annotated[str, Path(pattern=IDENTIFIER_PATTERN)]
) -> MemoryPrincipal:
    """所有端点：令牌必须含 memory:caller，且路径 caller 与令牌一致。"""

    principal = await authenticate(request, caller_id)
    if MEMORY_SCOPE not in principal.scopes:
        raise PermissionDenied()
    return principal


async def require_admin(
    request: Request, caller_id: Annotated[str, Path(pattern=IDENTIFIER_PATTERN)]
) -> MemoryPrincipal:
    principal = await require_caller(request, caller_id)
    if MEMORY_ADMIN_SCOPE not in principal.scopes:
        raise PermissionDenied()
    return principal


def require_idempotency_key(
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> str:
    """进入服务前检查：缺失 400，格式不符 422。"""

    if idempotency_key is None:
        raise IdempotencyKeyRequired()
    if _IDEMPOTENCY_KEY.fullmatch(idempotency_key) is None:
        raise InvalidRequest("Idempotency-Key must match [A-Za-z0-9._:-]{1,255}")
    return idempotency_key


def resolve_command(revision: Annotated[int, Path(ge=1)], body: ResolveIn) -> RevisionResolve:
    return RevisionResolve(
        revision=revision,
        resolution=Resolution(body.resolution),
        expected_current_revision=body.expected_current_revision,
        reason=body.reason,
    )


CallerParam = Annotated[str, Path(pattern=IDENTIFIER_PATTERN)]
SpaceParam = Annotated[str, Path(pattern=IDENTIFIER_PATTERN)]
EpisodeParam = Annotated[UUID, Path()]
ItemParam = Annotated[UUID, Path()]
TaskParam = Annotated[UUID, Path()]
Principal = Annotated[MemoryPrincipal, Depends(require_caller)]
Admin = Annotated[MemoryPrincipal, Depends(require_admin)]
Services = Annotated[MemoryServices, Depends(services)]
IdempotencyKey = Annotated[str, Depends(require_idempotency_key)]
ResolveCommand = Annotated[RevisionResolve, Depends(resolve_command)]
