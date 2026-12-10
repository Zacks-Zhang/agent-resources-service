"""原生 ARS Model API v1 请求模型：extra=forbid，标识符与数值范围在入口校验。

类型保持严格（字符串不会被隐式转成数字或布尔）；https 端点与 secret_ref 格式属于领域规则，
由应用层以 400 invalid_request 报告，这里只要求非空文本。
"""

from __future__ import annotations

import math
from typing import Annotated, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    Strict,
    model_validator,
)

from ars.domains.model.domain.models import ModelCapabilities

IDENTIFIER_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$"
_MAX_INPUTS = 2048
_MAX_STOP = 4


def _nonblank(value: str) -> str:
    """非空白且不含 NUL（PostgreSQL 文本不接受 NUL 字符）。"""

    if not value.strip() or "\x00" in value:
        raise ValueError("must not be blank or contain NUL")
    return value


def _finite(value: float) -> float:
    if not math.isfinite(value):
        raise ValueError("must be a finite number")
    return value


def _stop_shape(value: str | list[str]) -> str | list[str]:
    if isinstance(value, list) and not 1 <= len(value) <= _MAX_STOP:
        raise ValueError("stop must contain between 1 and 4 strings")
    return value


def _input_shape(value: str | list[str]) -> str | list[str]:
    if isinstance(value, list) and not 1 <= len(value) <= _MAX_INPUTS:
        raise ValueError("input must contain between 1 and 2048 strings")
    return value


Identifier = Annotated[str, Field(pattern=IDENTIFIER_PATTERN, max_length=256)]
PositiveInt = Annotated[int, Field(ge=1), Strict()]
StrictBool = Annotated[bool, Strict()]
NonBlankText = Annotated[str, Field(min_length=1), AfterValidator(_nonblank)]
FiniteFloat = Annotated[float, Strict(), AfterValidator(_finite)]
UserLabel = Annotated[str, Field(max_length=255)]
StopIn = Annotated[str | list[NonBlankText], AfterValidator(_stop_shape)]
EmbeddingInputIn = Annotated[str | list[NonBlankText], AfterValidator(_input_shape)]
ExecutionModeIn = Literal["sync", "async"]
EncodingFormatIn = Literal["float", "base64"]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CapabilitiesIn(_Model):
    chat: StrictBool
    tools: StrictBool
    vision: StrictBool
    embedding: StrictBool
    rerank: StrictBool
    json_schema: StrictBool
    stream: StrictBool

    def to_domain(self) -> ModelCapabilities:
        return ModelCapabilities(**self.model_dump())


class ModelCreateIn(_Model):
    model_id: Identifier
    display_name: Annotated[NonBlankText, Field(max_length=255)]
    capabilities: CapabilitiesIn
    max_context_tokens: PositiveInt
    max_output_tokens: PositiveInt


class EndpointCreateIn(_Model):
    endpoint_id: Identifier
    model_id: Identifier
    provider_model_id: Annotated[NonBlankText, Field(max_length=255)]
    base_url: NonBlankText
    secret_ref: NonBlankText
    data_region: Identifier


class RouteCandidateIn(_Model):
    endpoint_id: Identifier
    weight: PositiveInt


class RoutePolicyIn(_Model):
    allow_failover: StrictBool
    data_region: Identifier


class RouteRevisionCreateIn(_Model):
    model_id: Identifier
    candidates: list[RouteCandidateIn] = Field(min_length=1)
    policy: RoutePolicyIn


class ChatMessageIn(_Model):
    role: Literal["system", "user", "assistant"]
    content: NonBlankText


class ChatCompletionsIn(_Model):
    alias: Identifier
    execution_mode: ExecutionModeIn = "sync"
    messages: list[ChatMessageIn] = Field(min_length=1)
    max_completion_tokens: PositiveInt | None = None
    temperature: FiniteFloat | None = Field(default=None, ge=0, le=2)
    top_p: FiniteFloat | None = Field(default=None, ge=0, le=1)
    frequency_penalty: FiniteFloat | None = Field(default=None, ge=-2, le=2)
    presence_penalty: FiniteFloat | None = Field(default=None, ge=-2, le=2)
    stop: StopIn | None = None
    user: UserLabel | None = None


class EmbeddingsIn(_Model):
    alias: Identifier
    execution_mode: ExecutionModeIn = "sync"
    input: EmbeddingInputIn
    dimensions: PositiveInt | None = None
    encoding_format: EncodingFormatIn = "float"
    user: UserLabel | None = None


class RerankIn(_Model):
    alias: Identifier
    execution_mode: ExecutionModeIn = "sync"
    query: NonBlankText
    documents: list[NonBlankText] = Field(min_length=1)
    top_n: PositiveInt | None = None

    @model_validator(mode="after")
    def _top_n_within_documents(self) -> RerankIn:
        if self.top_n is not None and self.top_n > len(self.documents):
            raise ValueError("top_n must not exceed the number of documents")
        return self
