"""MCP 能力视图管理/诊断端点：自包含 prefix、tags 与鉴权依赖。"""

from __future__ import annotations

from collections.abc import Callable, Coroutine
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends, Header, Path, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from fastapi.routing import APIRoute
from sqlalchemy.exc import IntegrityError

from ars.domains.mcp.api.auth import (
    ADMIN_SCOPE,
    CALLER_SCOPE,
    PLATFORM_ADMIN_SCOPE,
    SCOPE_HEADER,
    AuthenticatedCallerScope,
    CallerScopeAuthenticator,
)
from ars.domains.mcp.api.container import McpControlPlaneServices
from ars.domains.mcp.api.errors import (
    ControlPlaneUnavailable,
    ExpectedBaseRequired,
    InvalidIfMatch,
    InvalidRequest,
    PermissionDenied,
    RefreshTaskNotFound,
    problem_response,
)
from ars.domains.mcp.api.schemas import (
    BindingsIn,
    BindingsOut,
    HeadOut,
    RefreshAcceptedOut,
    RefreshRequestIn,
    ReplayOut,
    RevokeKeyIn,
    RevokeKeyOut,
    TaskOut,
    ViewOut,
    head_response,
    replay_response,
    revoke_response,
    task_response,
    view_response,
)
from ars.domains.mcp.application.ports import ExpectedBase
from ars.domains.mcp.domain.catalog import SourceBinding, SourceType
from ars.domains.mcp.domain.errors import (
    AvailabilityNotAccepted,
    CallerScopeMismatch,
    CapabilityViewChanged,
    McpControlPlaneError,
)
from ars.domains.mcp.domain.scope import CallerScope

IDENTIFIER_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$"
_IF_MATCH_SEGMENTS = 3
_FORBIDDEN_REFRESH_KEYS = frozenset(
    {"availability", "available", "overlay", "route_states", "route_state", "mappings", "entries"}
)


class McpApiRoute(APIRoute):
    """把控制面错误转换为统一 problem 响应，无需改动共享应用工厂。"""

    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        original = super().get_route_handler()

        async def handler(request: Request) -> Response:
            try:
                return await original(request)
            except McpControlPlaneError as error:
                return problem_response(error)
            except RequestValidationError as error:
                return problem_response(InvalidRequest(_validation_message(error)))
            except ValueError as error:
                return problem_response(InvalidRequest(str(error) or InvalidRequest.message))
            except IntegrityError:
                return problem_response(
                    CapabilityViewChanged("request conflicts with committed control plane state")
                )

        return handler


def _validation_message(error: RequestValidationError) -> str:
    if not error.errors():
        return InvalidRequest.message
    return str(error.errors()[0].get("msg", InvalidRequest.message))


def _clock() -> datetime:
    return datetime.now(UTC)


def _authenticator(request: Request) -> CallerScopeAuthenticator:
    authenticator = getattr(request.app.state, "mcp_caller_scope_authenticator", None)
    if authenticator is None:
        authenticator = CallerScopeAuthenticator.from_environment(_clock)
        request.app.state.mcp_caller_scope_authenticator = authenticator
    return authenticator


def _authenticate(request: Request, caller_id: str | None) -> AuthenticatedCallerScope:
    scope = _authenticator(request).authenticate(request.headers.get(SCOPE_HEADER))
    if caller_id is not None and scope.caller_id != caller_id:
        raise CallerScopeMismatch()
    return scope


def require_caller_scope(
    request: Request, caller_id: Annotated[str, Path(pattern=IDENTIFIER_PATTERN)]
) -> AuthenticatedCallerScope:
    scope = _authenticate(request, caller_id)
    if not scope.allows(CALLER_SCOPE):
        raise PermissionDenied()
    return scope


def require_platform_admin_scope(request: Request) -> AuthenticatedCallerScope:
    """全局签名 key 端点：平台管理员权限，租户管理员不能撤销全局 key。"""

    scope = _authenticate(request, None)
    if not scope.allows(PLATFORM_ADMIN_SCOPE):
        raise PermissionDenied()
    return scope


def require_token_caller_scope(request: Request) -> AuthenticatedCallerScope:
    """无 caller 路径参数的端点：只按令牌 caller 做 RLS 作用域。"""

    scope = _authenticate(request, None)
    if not scope.allows(CALLER_SCOPE):
        raise PermissionDenied()
    return scope


def require_caller_admin(
    request: Request, caller_id: Annotated[str, Path(pattern=IDENTIFIER_PATTERN)]
) -> AuthenticatedCallerScope:
    scope = _authenticate(request, caller_id)
    if not (scope.allows(CALLER_SCOPE) and scope.allows(ADMIN_SCOPE)):
        raise PermissionDenied()
    return scope


def _services(request: Request) -> McpControlPlaneServices:
    services = getattr(request.app.state, "mcp_control_plane_services", None)
    if services is None:
        raise ControlPlaneUnavailable()
    return services


def _expected_from_if_match(value: str) -> ExpectedBase:
    parts = value.split(":")
    if len(parts) != _IF_MATCH_SEGMENTS:
        raise InvalidIfMatch()
    try:
        snapshot_revision, overlay_revision, head_epoch = (int(part) for part in parts)
    except ValueError as error:
        raise InvalidIfMatch() from error
    if min(snapshot_revision, overlay_revision, head_epoch) < 0:
        raise InvalidIfMatch()
    return ExpectedBase(
        head_epoch=head_epoch,
        snapshot_revision=snapshot_revision,
        overlay_revision=overlay_revision,
    )


@dataclass(frozen=True, slots=True)
class RefreshCommand:
    scope: AuthenticatedCallerScope
    expected: ExpectedBase
    idempotency_key: str | None


def parse_refresh(
    request: Request,
    caller_id: Annotated[str, Path(pattern=IDENTIFIER_PATTERN)],
    if_match: Annotated[str | None, Header(alias="If-Match")] = None,
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
    body: Annotated[RefreshRequestIn | None, Body()] = None,
) -> RefreshCommand:
    scope = _authenticate(request, caller_id)
    if not scope.allows(CALLER_SCOPE):
        raise PermissionDenied()
    if body is not None and set(body.model_extra or {}) & _FORBIDDEN_REFRESH_KEYS:
        raise AvailabilityNotAccepted()
    if body is not None and body.expected_base is not None:
        base = body.expected_base
        expected = ExpectedBase(
            head_epoch=base.head_epoch,
            snapshot_revision=base.snapshot_revision,
            overlay_revision=base.overlay_revision,
        )
    elif if_match is not None:
        expected = _expected_from_if_match(if_match)
    else:
        raise ExpectedBaseRequired()
    return RefreshCommand(scope=scope, expected=expected, idempotency_key=idempotency_key)


def _scope_for(scope: AuthenticatedCallerScope, workspace_id: str) -> CallerScope:
    return CallerScope(
        tenant_id=scope.tenant_id, caller_id=scope.caller_id, workspace_id=workspace_id
    )


router = APIRouter(
    prefix="/api/v1",
    tags=["mcp-capability-view"],
    route_class=McpApiRoute,
)


@router.post(
    "/callers/{caller_id}/mcp/workspaces/{workspace_id}/capability-snapshots:refresh",
    status_code=202,
    response_model=RefreshAcceptedOut,
)
async def refresh_capability_snapshot(
    request: Request,
    workspace_id: Annotated[str, Path(pattern=IDENTIFIER_PATTERN)],
    command: Annotated[RefreshCommand, Depends(parse_refresh)],
) -> JSONResponse:
    task = await _services(request).start_refresh(
        _scope_for(command.scope, workspace_id),
        expected=command.expected,
        idempotency_key=command.idempotency_key,
    )
    location = (
        f"/api/v1/mcp/capability-view-refresh-tasks/{task.task_id}?workspace_id={workspace_id}"
    )
    return JSONResponse(
        status_code=202,
        content={"task_id": task.task_id, "status": task.status},
        headers={"Location": location},
    )


@router.get(
    "/callers/{caller_id}/mcp/workspaces/{workspace_id}/capability-view/head",
    response_model=HeadOut,
)
async def read_capability_view_head(
    request: Request,
    workspace_id: Annotated[str, Path(pattern=IDENTIFIER_PATTERN)],
    scope: Annotated[AuthenticatedCallerScope, Depends(require_caller_scope)],
) -> HeadOut:
    diagnostics = await _services(request).head(_scope_for(scope, workspace_id))
    return head_response(diagnostics)


@router.get(
    "/callers/{caller_id}/mcp/workspaces/{workspace_id}/capability-view/"
    "{snapshot_revision}/{overlay_revision}",
    response_model=ViewOut,
)
async def read_capability_view(
    request: Request,
    workspace_id: Annotated[str, Path(pattern=IDENTIFIER_PATTERN)],
    snapshot_revision: Annotated[int, Path(ge=1)],
    overlay_revision: Annotated[int, Path(ge=1)],
    scope: Annotated[AuthenticatedCallerScope, Depends(require_caller_scope)],
) -> ViewOut:
    diagnostics = await _services(request).view(
        _scope_for(scope, workspace_id),
        snapshot_revision=snapshot_revision,
        overlay_revision=overlay_revision,
    )
    return view_response(diagnostics, include_upstream=scope.allows(ADMIN_SCOPE))


@router.post("/mcp/capability-view-signing-keys/{key_id}:revoke", response_model=RevokeKeyOut)
async def revoke_signing_key(
    request: Request,
    key_id: Annotated[str, Path(pattern=IDENTIFIER_PATTERN)],
    body: RevokeKeyIn,
    scope: Annotated[AuthenticatedCallerScope, Depends(require_platform_admin_scope)],
) -> RevokeKeyOut:
    revoked = await _services(request).revoke_key(
        key_id=key_id,
        reason=body.reason,
        evidence_ref=body.evidence_ref,
        revocation_id=body.revocation_id,
    )
    return revoke_response(revoked)


@router.get(
    "/mcp/capability-view-signing-keys/{key_id}/events:replay",
    response_model=ReplayOut,
)
async def replay_signing_key_events(
    request: Request,
    key_id: Annotated[str, Path(pattern=IDENTIFIER_PATTERN)],
    scope: Annotated[AuthenticatedCallerScope, Depends(require_platform_admin_scope)],
    after_revision: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
) -> ReplayOut:
    events = await _services(request).replay_events(
        key_id=key_id, after_revision=after_revision, limit=limit
    )
    return replay_response(key_id, events, after_revision)


@router.get("/mcp/capability-view-refresh-tasks/{task_id}", response_model=TaskOut)
async def read_refresh_task(
    request: Request,
    task_id: Annotated[str, Path(pattern=IDENTIFIER_PATTERN)],
    workspace_id: Annotated[str, Query(pattern=IDENTIFIER_PATTERN)],
    scope: Annotated[AuthenticatedCallerScope, Depends(require_token_caller_scope)],
) -> TaskOut:
    task = await _services(request).refresh_task(_scope_for(scope, workspace_id), task_id)
    if task is None:
        raise RefreshTaskNotFound()
    return task_response(task)


@router.put(
    "/callers/{caller_id}/mcp/workspaces/{workspace_id}/bindings",
    response_model=BindingsOut,
)
async def replace_workspace_bindings(
    request: Request,
    workspace_id: Annotated[str, Path(pattern=IDENTIFIER_PATTERN)],
    body: BindingsIn,
    scope: Annotated[AuthenticatedCallerScope, Depends(require_caller_admin)],
) -> BindingsOut:
    bindings = []
    for item in body.bindings:
        try:
            source_type = SourceType(item.source_type)
        except ValueError as error:
            raise InvalidRequest(f"unknown source_type: {item.source_type}") from error
        bindings.append(
            SourceBinding(
                binding_id=item.binding_id,
                binding_revision=item.binding_revision,
                source_type=source_type,
                facade_contract_revision=item.facade_contract_revision,
            )
        )
    count = await _services(request).replace_bindings(
        _scope_for(scope, workspace_id),
        bindings=bindings,
        exposure_config_revision=body.exposure_config_revision,
        alias_config_revision=body.alias_config_revision,
    )
    return BindingsOut(binding_count=count)
