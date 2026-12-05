"""原生视图：OpenAPI 响应模型（仅文档用）与 NativeRenderer（ports.InvocationRenderer）。

响应只暴露实际模型、route revision、provider request ID、usage 与 finish reason；
endpoint、base_url 与 secret 永不进入视图。usage 未知时显式 status=unknown，绝不写成 0。
"""

from __future__ import annotations

import base64
import json
import struct
from datetime import datetime
from typing import Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict

from ars.domains.model.api.errors import (
    PROBLEM_MEDIA_TYPE,
    problem_body,
    retry_after_headers,
)
from ars.domains.model.domain.errors import InvalidUpstreamResponse, ModelError
from ars.domains.model.domain.models import ModelInvocation, Usage
from ars.domains.model.ports import RenderedResponse
from ars.domains.model.providers.spi import (
    ChatResult,
    EmbeddingResult,
    EncodingFormat,
    RerankResult,
)

JSON_MEDIA_TYPE = "application/json"

__all__ = [
    "CapabilitiesOut",
    "CapabilitiesView",
    "ChatCompletionView",
    "EmbeddingItem",
    "EmbeddingView",
    "EndpointView",
    "ModelList",
    "ModelListEntry",
    "ModelView",
    "NativeRenderer",
    "RerankResultItem",
    "RerankView",
    "RouteCandidateOut",
    "RoutePolicyOut",
    "RouteRevisionView",
    "UsageKnown",
    "UsageUnknown",
    "base64_embedding",
    "json_bytes",
]


class _Out(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CapabilitiesOut(_Out):
    chat: bool
    tools: bool
    vision: bool
    embedding: bool
    rerank: bool
    json_schema: bool
    stream: bool


class ModelView(_Out):
    model_id: str
    display_name: str
    capabilities: CapabilitiesOut
    max_context_tokens: int
    max_output_tokens: int


class EndpointView(_Out):
    endpoint_id: str
    model_id: str
    provider_id: Literal["direct-model"]
    provider_model_id: str
    data_region: str


class RouteCandidateOut(_Out):
    endpoint_id: str
    weight: int


class RoutePolicyOut(_Out):
    allow_failover: bool
    data_region: str


class RouteRevisionView(_Out):
    alias: str
    revision: int
    model_id: str
    candidates: list[RouteCandidateOut]
    policy: RoutePolicyOut
    published_at: datetime


class ModelListEntry(_Out):
    alias: str
    model_id: str
    route_revision: int
    capabilities: CapabilitiesOut


class ModelList(_Out):
    object: Literal["list"]
    data: list[ModelListEntry]


class LimitsOut(_Out):
    max_context_tokens: int
    max_output_tokens: int


class CapabilitiesView(_Out):
    alias: str
    model_id: str
    route_revision: int
    capabilities: CapabilitiesOut
    limits: LimitsOut
    profiles: list[Literal["chat_completions", "embeddings"]]
    execution_modes: list[Literal["sync"]]
    stream: Literal[False]
    responses: Literal[False]
    batches: Literal[False]


class UsageKnown(_Out):
    status: Literal["known"]
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int


class UsageUnknown(_Out):
    status: Literal["unknown"]


class InvocationFields(_Out):
    invocation_id: UUID
    alias: str
    model: str
    route_revision: int
    provider_request_id: str | None
    usage: UsageKnown | UsageUnknown


class ChatCompletionView(InvocationFields):
    finish_reason: Literal["stop", "length", "content_filter"]
    content: str


class EmbeddingItem(_Out):
    index: int
    embedding: list[float] | str


class EmbeddingView(InvocationFields):
    dimensions: int
    encoding_format: EncodingFormat
    data: list[EmbeddingItem]


class RerankResultItem(_Out):
    index: int
    relevance_score: float


class RerankView(InvocationFields):
    results: list[RerankResultItem]


def json_bytes(body: dict[str, object]) -> bytes:
    return json.dumps(body, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode(
        "utf-8"
    )


def base64_embedding(vector: tuple[float, ...]) -> str:
    """little-endian IEEE-754 float32 连续编码后的标准 Base64（字节数 = dimensions × 4）。"""

    try:
        raw = struct.pack(f"<{len(vector)}f", *vector)
    except OverflowError:
        raise InvalidUpstreamResponse("embedding values are not representable as float32") from None
    return base64.b64encode(raw).decode("ascii")


def usage_view(usage: Usage) -> dict[str, object]:
    if not usage.known:
        return {"status": "unknown"}
    return {
        "status": "known",
        "prompt_tokens": usage.prompt_tokens,
        "completion_tokens": usage.completion_tokens,
        "total_tokens": usage.total_tokens,
    }


def error_response(error: ModelError) -> RenderedResponse:
    """原生错误：RFC 9457 problem+json；退避提示同时进入 detail 旁的 retry_after_ms 与头。"""

    return RenderedResponse(
        status_code=error.status_code,
        body=json_bytes(problem_body(error, request_id=uuid4().hex)),
        headers={
            "content-type": PROBLEM_MEDIA_TYPE,
            **retry_after_headers(error.retry_after_ms),
        },
    )


class NativeRenderer:
    """同一 application contract 的原生协议适配器。"""

    def render_chat(self, invocation: ModelInvocation, result: ChatResult) -> RenderedResponse:
        body = _fields(invocation, model=result.provider_model, usage=result.usage) | {
            "finish_reason": result.finish_reason,
            "content": result.content,
        }
        return _ok(body)

    def render_embeddings(
        self,
        invocation: ModelInvocation,
        result: EmbeddingResult,
        *,
        encoding_format: EncodingFormat,
    ) -> RenderedResponse:
        body = _fields(invocation, model=result.provider_model, usage=result.usage) | {
            "dimensions": len(result.vectors[0]),
            "encoding_format": encoding_format,
            "data": [
                {"index": index, "embedding": _vector(vector, encoding_format)}
                for index, vector in enumerate(result.vectors)
            ],
        }
        return _ok(body)

    def render_rerank(self, invocation: ModelInvocation, result: RerankResult) -> RenderedResponse:
        body = _fields(invocation, model=result.provider_model, usage=result.usage) | {
            "results": [
                {"index": index, "relevance_score": score} for index, score in result.results
            ],
        }
        return _ok(body)

    def render_error(self, error: ModelError) -> RenderedResponse:
        return error_response(error)


def _fields(invocation: ModelInvocation, *, model: str, usage: Usage) -> dict[str, object]:
    return {
        "invocation_id": str(invocation.invocation_id),
        "alias": invocation.alias,
        "model": model,
        "route_revision": invocation.route_revision,
        "provider_request_id": invocation.provider_request_id,
        "usage": usage_view(usage),
    }


def _vector(vector: tuple[float, ...], encoding_format: EncodingFormat) -> list[float] | str:
    if encoding_format == "base64":
        return base64_embedding(vector)
    return list(vector)


def _ok(body: dict[str, object]) -> RenderedResponse:
    return RenderedResponse(
        status_code=200, body=json_bytes(body), headers={"content-type": JSON_MEDIA_TYPE}
    )
