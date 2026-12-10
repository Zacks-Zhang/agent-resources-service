"""RFC 9457 problem 响应：正文形状由 contracts/common/problem-details.schema.json 冻结。"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from uuid import uuid4

from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from ars.domains.knowledge.application.task_views import problem_body
from ars.domains.knowledge.domain.errors import KnowledgeError

REQUEST_ID_HEADER = "X-Request-Id"
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}")
_CODE = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,63}")
_MAX_DETAILS = 32
_MESSAGE_LIMIT = 1024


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
        field = _field(item.get("loc"))
        if field:
            detail["field"] = field
        details.append(detail)
    return details


def _safe_code(value: str) -> str:
    return value if _CODE.fullmatch(value) is not None else "invalid"


def _message(value: str) -> str:
    text = value.removeprefix("Value error, ").strip()[:_MESSAGE_LIMIT]
    return text or "invalid value"


def _field(loc: object) -> str:
    if not isinstance(loc, tuple):
        return ""
    return ".".join(str(part) for part in loc if part != "body")[:256]


def problem_response(
    error: KnowledgeError,
    *,
    request_id: str,
    details: Sequence[Mapping[str, object]] = (),
) -> JSONResponse:
    """正文由 application.task_views.problem_body 生成；details 只随 422 字段错误出现。"""

    return JSONResponse(
        status_code=error.status_code,
        content=problem_body(error, request_id=request_id, details=details),
        media_type="application/problem+json",
    )
