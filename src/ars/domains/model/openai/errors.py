"""OpenAI-compatible error envelope 与重试信号。

非 SSE 错误统一为 {"error":{"message","type","param","code"}}；message 脱敏。
所有 4xx（429 除外）与 502/503/504 携带 x-should-retry:false；429 携带 Retry-After。
"""

from __future__ import annotations

from fastapi import Response

from ars.domains.model.api.errors import retry_after_headers
from ars.domains.model.api.responses import JSON_MEDIA_TYPE, json_bytes
from ars.domains.model.domain.errors import ModelError
from ars.domains.model.ports import RenderedResponse

SHOULD_RETRY_HEADER = "x-should-retry"
_TYPE_BY_STATUS = {
    400: "invalid_request_error",
    401: "authentication_error",
    403: "permission_error",
    404: "not_found_error",
    409: "invalid_request_error",
    413: "invalid_request_error",
    422: "invalid_request_error",
    429: "rate_limit_error",
}
_STATUS_BY_CODE = {
    "capability_unsupported": 400,
    "execution_mode_unsupported": 400,
}
_CODE_OVERRIDES = {"alias_not_found": "model_not_found"}
_NO_RETRY_STATUSES = frozenset({502, 503, 504})
_RATE_LIMITED = 429
_SERVER_ERROR = "server_error"
_CLIENT_ERROR = 400
_SERVER_ERROR_STATUS = 500

__all__ = [
    "RequestTooLarge",
    "SHOULD_RETRY_HEADER",
    "UnsupportedParameter",
    "error_render",
    "error_response",
    "unsupported_endpoint_response",
]


class UnsupportedParameter(ModelError):
    """冻结矩阵外的请求字段：400 invalid_request_error / unsupported_parameter。"""

    code = "unsupported_parameter"
    status_code = 400
    message = "request parameter is not supported by this profile"


class RequestTooLarge(ModelError):
    code = "request_too_large"
    status_code = 413
    message = "request body exceeds 1 MiB"


def error_render(error: ModelError) -> RenderedResponse:
    """供 application 在 tx2 持久化：原状态码、原字节与白名单头（x-should-retry/Retry-After）。"""

    status = _STATUS_BY_CODE.get(error.code, error.status_code)
    code = _CODE_OVERRIDES.get(error.code, error.code)
    param = error.details.get("param")
    body = {
        "error": {
            "message": error.detail,
            "type": _TYPE_BY_STATUS.get(status, _SERVER_ERROR),
            "param": param if isinstance(param, str) else None,
            "code": code,
        }
    }
    headers = {"content-type": JSON_MEDIA_TYPE}
    headers.update(retry_after_headers(error.retry_after_ms))
    if _no_retry(status):
        headers[SHOULD_RETRY_HEADER] = "false"
    return RenderedResponse(status_code=status, body=json_bytes(body), headers=headers)


def error_response(error: ModelError) -> Response:
    """路由阶段（认证、请求解析、容器缺失）抛出的 ModelError 使用同一 envelope。"""

    rendered = error_render(error)
    return Response(
        content=rendered.body,
        status_code=rendered.status_code,
        headers=dict(rendered.headers),
    )


def unsupported_endpoint_response() -> Response:
    """未开放端点统一 404 unsupported_endpoint，不以空结果或伪成功冒充。"""

    body = {
        "error": {
            "message": "this endpoint is not part of the OpenAI-compatible profile v1",
            "type": "not_found_error",
            "param": None,
            "code": "unsupported_endpoint",
        }
    }
    return Response(
        status_code=404,
        content=json_bytes(body),
        headers={"content-type": JSON_MEDIA_TYPE, SHOULD_RETRY_HEADER: "false"},
    )


def _no_retry(status: int) -> bool:
    in_client_range = _CLIENT_ERROR <= status < _SERVER_ERROR_STATUS and status != _RATE_LIMITED
    return in_client_range or status in _NO_RETRY_STATUSES
