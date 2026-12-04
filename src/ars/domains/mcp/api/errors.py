"""API 层稳定错误与统一 problem 响应。"""

from __future__ import annotations

from fastapi.responses import JSONResponse

from ars.domains.mcp.domain.errors import McpControlPlaneError


class AuthenticationRequired(McpControlPlaneError):
    code = "authentication_required"
    status_code = 401
    message = "caller scope token is required"


class PermissionDenied(McpControlPlaneError):
    code = "permission_denied"
    status_code = 403
    message = "caller scope does not permit this operation"


class CallerScopeUnavailable(McpControlPlaneError):
    code = "caller_scope_unavailable"
    status_code = 503
    message = "caller scope verification is unavailable"


class InvalidIfMatch(McpControlPlaneError):
    code = "invalid_if_match"
    status_code = 400
    message = "If-Match must be <snapshot_revision>:<overlay_revision>:<head_epoch>"


class ExpectedBaseRequired(McpControlPlaneError):
    code = "expected_base_required"
    status_code = 400
    message = "refresh requires If-Match or an expected_base body field"


class RefreshTaskNotFound(McpControlPlaneError):
    code = "refresh_task_not_found"
    status_code = 404
    message = "refresh task is not visible in this caller scope"


class InvalidRequest(McpControlPlaneError):
    code = "invalid_request"
    status_code = 422
    message = "request body is not valid for this endpoint"


class ControlPlaneUnavailable(McpControlPlaneError):
    code = "control_plane_unavailable"
    status_code = 503
    message = "mcp control plane services are not configured"


def problem_response(error: McpControlPlaneError) -> JSONResponse:
    """统一错误形状：{"error": {"code", "message"}}。"""

    return JSONResponse(
        status_code=error.status_code,
        content={"error": {"code": error.code, "message": error.detail}},
    )
