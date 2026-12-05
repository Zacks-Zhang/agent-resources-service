"""OpenAI-compatible profile v1 请求模型：冻结字段矩阵，未知字段不得静默忽略。

pydantic 错误按第一条翻译：extra_forbidden / unsupported_parameter → 400 unsupported_parameter
（param=字段名）；类型与范围错误 → 400 invalid_request（param=字段名）。
"""

from __future__ import annotations

import math
from typing import Annotated, Literal, cast

from fastapi.exceptions import RequestValidationError
from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    Strict,
    ValidationError,
)
from pydantic_core import PydanticCustomError

from ars.domains.model.domain.errors import InvalidRequest, ModelError
from ars.domains.model.openai.errors import UnsupportedParameter

MAX_BODY_BYTES = 1024 * 1024
_MAX_INPUTS = 2048
_MAX_STOP = 4
_UNSUPPORTED = "unsupported_parameter"


def _nonblank(value: str) -> str:
    if not value.strip() or "\x00" in value:
        raise ValueError("must not be blank or contain NUL")
    return value


def _finite(value: float) -> float:
    if not math.isfinite(value):
        raise ValueError("must be a finite number")
    return value


def _single_n(value: object) -> object:
    if value is None or (isinstance(value, int) and not isinstance(value, bool) and value == 1):
        return value
    raise PydanticCustomError(_UNSUPPORTED, "n only supports null or 1")


def _no_stream(value: object) -> object:
    if value is True:
        raise PydanticCustomError(_UNSUPPORTED, "stream is not supported; omit it or use false")
    return value


def _text_response_format(value: object) -> object:
    if value is None or value == {"type": "text"}:
        return value
    raise PydanticCustomError(_UNSUPPORTED, "response_format only supports {'type': 'text'}")


def _stop_shape(value: str | list[str]) -> str | list[str]:
    if isinstance(value, list) and not 1 <= len(value) <= _MAX_STOP:
        raise ValueError("stop must contain between 1 and 4 strings")
    return value


def _input_shape(value: str | list[str]) -> str | list[str]:
    if isinstance(value, list) and not 1 <= len(value) <= _MAX_INPUTS:
        raise ValueError("input must contain between 1 and 2048 strings")
    return value


Identifier = Annotated[str, Field(min_length=1, max_length=256)]
PositiveInt = Annotated[int, Field(ge=1), Strict()]
StrictBool = Annotated[bool, Strict()]
NonBlankText = Annotated[str, Field(min_length=1), AfterValidator(_nonblank)]
FiniteFloat = Annotated[float, Strict(), AfterValidator(_finite)]
UserLabel = Annotated[str, Field(max_length=255)]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ChatMessageIn(_Model):
    role: Literal["system", "user", "assistant"]
    content: NonBlankText


class ChatCompletionsIn(_Model):
    model: Identifier
    messages: list[ChatMessageIn] = Field(min_length=1)
    max_completion_tokens: PositiveInt | None = None
    temperature: Annotated[FiniteFloat, Field(ge=0, le=2)] | None = None
    top_p: Annotated[FiniteFloat, Field(ge=0, le=1)] | None = None
    frequency_penalty: Annotated[FiniteFloat, Field(ge=-2, le=2)] | None = None
    presence_penalty: Annotated[FiniteFloat, Field(ge=-2, le=2)] | None = None
    stop: Annotated[str | list[NonBlankText], AfterValidator(_stop_shape)] | None = None
    n: Annotated[int | None, BeforeValidator(_single_n)] = None
    stream: Annotated[StrictBool, BeforeValidator(_no_stream)] = False
    response_format: Annotated[dict[str, str] | None, BeforeValidator(_text_response_format)] = None
    user: UserLabel | None = None


class EmbeddingsIn(_Model):
    model: Identifier
    input: Annotated[str | list[NonBlankText], AfterValidator(_input_shape)]
    encoding_format: Literal["float", "base64"] = "float"
    dimensions: PositiveInt | None = None
    user: UserLabel | None = None


def request_error(error: ValidationError | RequestValidationError) -> ModelError:
    """第一条校验错误决定响应；未知或不支持的字段与类型/范围错误使用不同 code。"""

    first: dict[str, object] = dict(error.errors()[0])
    param = _param(cast(tuple[int | str, ...], first["loc"]))
    if first["type"] in ("extra_forbidden", _UNSUPPORTED):
        return UnsupportedParameter(details={"param": param})
    return InvalidRequest("request field is invalid", details={"param": param})


def _param(loc: tuple[int | str, ...]) -> str:
    parts: list[str] = []
    locations = ("path", "query", "header", "cookie", "body")
    segments = loc[1:] if loc[0] in locations else loc
    for part in segments:
        if isinstance(part, int):
            parts.append(f"[{part}]")
        else:
            parts.append(part if not parts else f".{part}")
    return "".join(parts)
