"""模型 API 的 FastAPI 依赖：服务容器、认证主体、scope 与 Idempotency-Key 校验。"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Annotated

from fastapi import Depends, Header, Path, Request

from ars.domains.mcp.api import errors as mcp_errors
from ars.domains.mcp.api.auth import SCOPE_HEADER, CallerScopeAuthenticator
from ars.domains.model.api.auth import ModelPrincipal, ModelRequestAuthenticator
from ars.domains.model.api.errors import ValidationProblem
from ars.domains.model.api.services import ModelServices
from ars.domains.model.domain.errors import (
    CallerScopeUnavailable,
    IdempotencyKeyRequired,
    ModelUnavailable,
    PermissionDenied,
)
from ars.domains.model.domain.scope import MODEL_ADMIN_SCOPE, MODEL_CALLER_SCOPE

IDENTIFIER_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$"
_IDEMPOTENCY_KEY = re.compile(r"[A-Za-z0-9._:-]{1,255}")
_KEY_PATTERN = "[A-Za-z0-9._:-]{1,255}"


def _clock() -> datetime:
    return datetime.now(UTC)


def _environment_authenticator() -> CallerScopeAuthenticator:
    """环境变量缺失/过短时 mcp 域抛 CallerScopeUnavailable，转为模型域同名错误（503）。"""

    try:
        return CallerScopeAuthenticator.from_environment(_clock)
    except mcp_errors.CallerScopeUnavailable as error:
        raise CallerScopeUnavailable(error.detail) from None


def services(request: Request) -> ModelServices:
    """服务容器缺失即 503 model_unavailable（可重试）。"""

    found: ModelServices | None = getattr(request.app.state, "model_services", None)
    if found is None:
        raise ModelUnavailable()
    return found


def authenticator(request: Request) -> ModelRequestAuthenticator:
    scopes: CallerScopeAuthenticator | None = getattr(
        request.app.state, "model_caller_scope_authenticator", None
    )
    if scopes is None:
        scopes = _environment_authenticator()
        request.app.state.model_caller_scope_authenticator = scopes
    return ModelRequestAuthenticator(scopes=scopes)


async def authenticate(request: Request, caller_id: str | None) -> ModelPrincipal:
    """原生与 OpenAI 兼容路径共用：令牌来自 X-ARS-Caller-Scope（原生）或调用方给定的头。"""

    return await authenticator(request).authenticate(
        scope_header=request.headers.get(SCOPE_HEADER), caller_id=caller_id
    )


async def require_caller(
    request: Request, caller_id: Annotated[str, Path(pattern=IDENTIFIER_PATTERN)]
) -> ModelPrincipal:
    """原生端点：令牌必须含 model:caller，且路径 caller 与令牌一致。"""

    principal = await authenticate(request, caller_id)
    if MODEL_CALLER_SCOPE not in principal.scopes:
        raise PermissionDenied()
    return principal


async def require_admin(
    principal: Annotated[ModelPrincipal, Depends(require_caller)],
) -> ModelPrincipal:
    if MODEL_ADMIN_SCOPE not in principal.scopes:
        raise PermissionDenied()
    return principal


def require_idempotency_key(
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> str:
    """进入服务前检查：缺失 400 idempotency_key_required，格式不符 422 invalid_request。"""

    if idempotency_key is None:
        raise IdempotencyKeyRequired()
    if _IDEMPOTENCY_KEY.fullmatch(idempotency_key) is None:
        raise ValidationProblem(
            [
                {
                    "code": "string_pattern_mismatch",
                    "message": f"Idempotency-Key must match {_KEY_PATTERN}",
                    "field": "idempotency_key",
                }
            ]
        )
    return idempotency_key


AliasParam = Annotated[str, Path(pattern=IDENTIFIER_PATTERN)]
Principal = Annotated[ModelPrincipal, Depends(require_caller)]
Admin = Annotated[ModelPrincipal, Depends(require_admin)]
Services = Annotated[ModelServices, Depends(services)]
IdempotencyKey = Annotated[str, Depends(require_idempotency_key)]
