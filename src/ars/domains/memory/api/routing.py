"""记忆 API 路由类：把 MemoryError 与请求校验错误转换为 problem 响应。"""

from __future__ import annotations

from collections.abc import Callable, Coroutine
from typing import Any

from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import Response
from fastapi.routing import APIRoute

from ars.domains.memory.api.errors import (
    REQUEST_ID_HEADER,
    problem_response,
    request_id,
    validation_details,
)
from ars.domains.memory.domain.errors import InvalidRequest, MemoryError


class MemoryApiRoute(APIRoute):
    """把 MemoryError 与请求校验错误转换为 problem 响应；其他异常不捕获。"""

    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        original = super().get_route_handler()

        async def handler(request: Request) -> Response:
            request_id_value = request_id(request.headers.get(REQUEST_ID_HEADER))
            try:
                return await original(request)
            except MemoryError as error:
                return problem_response(error, request_id=request_id_value)
            except RequestValidationError as error:
                return problem_response(
                    InvalidRequest(InvalidRequest.message),
                    request_id=request_id_value,
                    details=validation_details(error),
                )

        return handler
