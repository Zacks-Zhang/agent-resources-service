"""RFC 9457 problem 响应（原生入口）：形状由 contracts/common/problem-details.schema.json 冻结。

pydantic 的 input 与 ctx 可能含请求正文，校验 details 只保留 code/message/field；
detail 不得包含上游地址、密钥或上游原文（由 ModelError 构造时保证）。
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping, Sequence
from typing import cast
from uuid import uuid4

from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from ars.domains.model.domain.errors import ModelError

REQUEST_ID_HEADER = "X-Request-Id"
PROBLEM_MEDIA_TYPE = "application/problem+json"
PROBLEM_TYPE_PREFIX = "urn:ars:problem:"
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}")
_CODE = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,63}")
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_MAX_DETAILS = 32
_MESSAGE_LIMIT = 1024
_DETAIL_LIMIT = 2048
_VALIDATION_STATUS = 422
_FIELD_LIMIT = 256
_MS_PER_SECOND = 1000

__all__ = [
    "PROBLEM_MEDIA_TYPE",
    "REQUEST_ID_HEADER",
    "ValidationProblem",
    "problem_body",
    "problem_response",
    "request_id",
    "retry_after_headers",
    "validation_body",
    "validation_details",
    "validation_response",
]


class ValidationProblem(Exception):
    """请求形状错误：422 problem+json，code=invalid_request，details 逐字段说明。"""

    def __init__(self, details: Sequence[Mapping[str, object]]) -> None:
        self.details: list[dict[str, object]] = [dict(detail) for detail in details]
        super().__init__("request validation failed")


def request_id(header: str | None) -> str:
    """优先沿用合法的 X-Request-Id；否则生成不可关联的请求标识。"""

    if header is not None and _IDENTIFIER.fullmatch(header) is not None:
        return header
    return uuid4().hex


def validation_details(error: RequestValidationError) -> list[dict[str, object]]:
    """只保留 loc/type/msg；pydantic 的 input 与 ctx 可能含正文，一律丢弃。"""

    details: list[dict[str, object]] = []
    for item in error.errors()[:_MAX_DETAILS]:
        detail: dict[str, object] = {
            "code": _safe_code(str(item.get("type", "invalid"))),
            "message": _message(str(item.get("msg", "invalid value"))),
        }
        field = _field(cast(tuple[int | str, ...], item.get("loc")))
        if field:
            detail["field"] = field
        details.append(detail)
    return details


def problem_body(error: ModelError, *, request_id: str) -> dict[str, object]:
    """RFC 9457 正文：retryable=false 时不携带 retry_after_ms（schema 约束）。"""

    body: dict[str, object] = {
        "type": f"{PROBLEM_TYPE_PREFIX}{error.code}",
        "title": _CAMEL.sub(" ", type(error).__name__).lower(),
        "status": error.status_code,
        "detail": error.detail[:_DETAIL_LIMIT],
        "code": error.code,
        "request_id": request_id,
        "retryable": error.retryable,
    }
    if error.retry_after_ms is not None:
        body["retry_after_ms"] = error.retry_after_ms
    return body


def validation_body(
    details: Sequence[Mapping[str, object]], *, request_id: str
) -> dict[str, object]:
    """请求形状错误统一为 422 invalid_request + 字段 details。"""

    return {
        "type": f"{PROBLEM_TYPE_PREFIX}invalid_request",
        "title": "invalid request",
        "status": _VALIDATION_STATUS,
        "detail": "request validation failed",
        "code": "invalid_request",
        "request_id": request_id,
        "retryable": False,
        "details": [dict(detail) for detail in details[:_MAX_DETAILS]],
    }


def retry_after_headers(retry_after_ms: int | None) -> dict[str, str]:
    """Retry-After 以秒为单位向上取整；只在错误携带退避提示时出现。"""

    if retry_after_ms is None:
        return {}
    return {"retry-after": str(max(1, math.ceil(retry_after_ms / _MS_PER_SECOND)))}


def problem_response(error: ModelError, *, request_id: str) -> JSONResponse:
    return JSONResponse(
        status_code=error.status_code,
        content=problem_body(error, request_id=request_id),
        media_type=PROBLEM_MEDIA_TYPE,
        headers=retry_after_headers(error.retry_after_ms),
    )


def validation_response(
    details: Sequence[Mapping[str, object]], *, request_id: str
) -> JSONResponse:
    return JSONResponse(
        status_code=_VALIDATION_STATUS,
        content=validation_body(details, request_id=request_id),
        media_type=PROBLEM_MEDIA_TYPE,
    )


def _safe_code(value: str) -> str:
    return value if _CODE.fullmatch(value) is not None else "invalid"


def _message(value: str) -> str:
    text = value.removeprefix("Value error, ").strip()[:_MESSAGE_LIMIT]
    return text or "invalid value"


def _field(loc: tuple[int | str, ...]) -> str:
    return ".".join(str(part) for part in loc if part != "body")[:_FIELD_LIMIT]
