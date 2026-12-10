"""OpenAI-compatible profile v1 视图：文档用响应模型与 OpenAIREnderer（ports.InvocationRenderer）。

Chat usage 未知时省略整个 usage；Embeddings usage 未知时抛 UsageUnavailable（application 用
render_error 持久化 502），不以 0 伪造计量。model 字段只回显 alias，实际 provider 模型
只进入原生审计。
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

from ars.domains.model.api.responses import base64_embedding, json_bytes
from ars.domains.model.domain.errors import ModelError, UsageUnavailable
from ars.domains.model.domain.models import ModelInvocation
from ars.domains.model.openai.errors import error_render
from ars.domains.model.ports import RenderedResponse
from ars.domains.model.providers.spi import (
    ChatResult,
    EmbeddingResult,
    EncodingFormat,
    RerankResult,
)

__all__ = [
    "OpenAIChatCompletion",
    "OpenAIChatCompletionChoice",
    "OpenAIChatCompletionMessage",
    "OpenAIChatUsage",
    "OpenAIEmbeddingItem",
    "OpenAIEmbeddingList",
    "OpenAIEmbeddingUsage",
    "OpenAIModel",
    "OpenAIModelList",
    "OpenAIREnderer",
]


class _Out(BaseModel):
    model_config = ConfigDict(extra="forbid")


class OpenAIChatCompletionMessage(_Out):
    role: Literal["assistant"]
    content: str


class OpenAIChatCompletionChoice(_Out):
    index: Literal[0]
    message: OpenAIChatCompletionMessage
    finish_reason: Literal["stop", "length", "content_filter"]


class OpenAIChatUsage(_Out):
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int


class OpenAIChatCompletion(_Out):
    id: str
    object: Literal["chat.completion"]
    created: int
    model: str
    choices: list[OpenAIChatCompletionChoice]
    usage: OpenAIChatUsage | None = None


class OpenAIEmbeddingItem(_Out):
    index: int
    object: Literal["embedding"]
    embedding: list[float] | str


class OpenAIEmbeddingUsage(_Out):
    prompt_tokens: int
    total_tokens: int


class OpenAIEmbeddingList(_Out):
    object: Literal["list"]
    data: list[OpenAIEmbeddingItem]
    model: str
    usage: OpenAIEmbeddingUsage


class OpenAIModel(_Out):
    id: str
    object: Literal["model"]
    created: int
    owned_by: Literal["ars"]


class OpenAIModelList(_Out):
    object: Literal["list"]
    data: list[OpenAIModel]


class OpenAIREnderer:
    """同一 application contract 的 OpenAI-compatible 协议适配器（非流式 JSON）。"""

    def render_chat(self, invocation: ModelInvocation, result: ChatResult) -> RenderedResponse:
        body: dict[str, object] = {
            "id": f"chatcmpl-{invocation.invocation_id.hex}",
            "object": "chat.completion",
            "created": int(invocation.created_at.timestamp()),
            "model": invocation.alias,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": result.content},
                    "finish_reason": result.finish_reason,
                }
            ],
        }
        if result.usage.known:
            body["usage"] = {
                "prompt_tokens": result.usage.prompt_tokens,
                "completion_tokens": result.usage.completion_tokens,
                "total_tokens": result.usage.total_tokens,
            }
        return _ok(body)

    def render_embeddings(
        self,
        invocation: ModelInvocation,
        result: EmbeddingResult,
        *,
        encoding_format: EncodingFormat,
    ) -> RenderedResponse:
        if not result.usage.known:
            raise UsageUnavailable()
        body = {
            "object": "list",
            "data": [
                {
                    "index": index,
                    "object": "embedding",
                    "embedding": _vector(vector, encoding_format),
                }
                for index, vector in enumerate(result.vectors)
            ],
            "model": invocation.alias,
            "usage": {
                "prompt_tokens": result.usage.prompt_tokens,
                "total_tokens": result.usage.total_tokens,
            },
        }
        return _ok(body)

    def render_rerank(self, invocation: ModelInvocation, result: RerankResult) -> RenderedResponse:
        raise NotImplementedError("the OpenAI-compatible profile v1 has no rerank endpoint")

    def render_error(self, error: ModelError) -> RenderedResponse:
        return error_render(error)


def _vector(vector: tuple[float, ...], encoding_format: EncodingFormat) -> list[float] | str:
    if encoding_format == "base64":
        return base64_embedding(vector)
    return list(vector)


def _ok(body: dict[str, object]) -> RenderedResponse:
    return RenderedResponse(
        status_code=200, body=json_bytes(body), headers={"content-type": "application/json"}
    )
