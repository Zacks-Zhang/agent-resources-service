"""ModelProviderSPI v1：模型 provider 的类型化端口（绑定、请求、结果、错误与协议）。

所有模型 frozen+slots+kw_only；可选字段必须显式传入 ``None``，不提供隐式默认。
``Usage`` 直接复用领域模型：只有“全部已知”与“全部未知”两种形态，未知不得估算成零。
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Literal, Protocol, runtime_checkable

from ars.domains.model.domain.models import Usage
from ars.plugin_runtime.egress_policy import SecretMaterial

type EncodingFormat = Literal["float", "base64"]

__all__ = [
    "ChatMessage",
    "ChatRequest",
    "ChatResult",
    "EmbeddingRequest",
    "EmbeddingResult",
    "EncodingFormat",
    "EndpointBinding",
    "ModelProviderSPI",
    "ProviderContext",
    "ProviderError",
    "ProviderErrorCode",
    "RerankRequest",
    "RerankResult",
    "SecretResolver",
]


@dataclass(frozen=True, slots=True, kw_only=True)
class EndpointBinding:
    """调用某个候选端点所需的最小绑定；``secret_ref`` 只是引用，不含明文。"""

    endpoint_id: str
    provider_model_id: str
    base_url: str
    secret_ref: str
    data_region: str


@dataclass(frozen=True, slots=True, kw_only=True)
class ProviderContext:
    """调用上下文；``deadline`` 为事件循环单调时钟上的绝对时刻。"""

    tenant_id: str
    caller_id: str
    request_id: str
    deadline: float | None


@dataclass(frozen=True, slots=True, kw_only=True)
class ChatMessage:
    role: str
    content: str


@dataclass(frozen=True, slots=True, kw_only=True)
class ChatRequest:
    messages: tuple[ChatMessage, ...]
    max_completion_tokens: int | None
    temperature: float | None
    top_p: float | None
    frequency_penalty: float | None
    presence_penalty: float | None
    stop: tuple[str, ...] | None
    user: str | None


@dataclass(frozen=True, slots=True, kw_only=True)
class EmbeddingRequest:
    input: tuple[str, ...]
    dimensions: int | None
    encoding_format: EncodingFormat


@dataclass(frozen=True, slots=True, kw_only=True)
class RerankRequest:
    query: str
    documents: tuple[str, ...]
    top_n: int | None


@dataclass(frozen=True, slots=True, kw_only=True)
class ChatResult:
    content: str
    finish_reason: str
    usage: Usage
    provider_request_id: str | None
    provider_model: str


@dataclass(frozen=True, slots=True, kw_only=True)
class EmbeddingResult:
    vectors: tuple[tuple[float, ...], ...]
    usage: Usage
    provider_request_id: str | None
    provider_model: str


@dataclass(frozen=True, slots=True, kw_only=True)
class RerankResult:
    results: tuple[tuple[int, float], ...]
    usage: Usage
    provider_request_id: str | None
    provider_model: str


class ProviderErrorCode(StrEnum):
    INVALID_CONFIG = "invalid_config"
    SECRET_UNAVAILABLE = "secret_unavailable"
    POLICY_DENIED = "policy_denied"
    TIMEOUT = "timeout"
    TRANSPORT_FAILURE = "transport_failure"
    UPSTREAM_STATUS = "upstream_status"
    INVALID_RESPONSE = "invalid_response"
    REQUEST_TOO_LARGE = "request_too_large"
    RESPONSE_TOO_LARGE = "response_too_large"
    SECRET_REFLECTION = "secret_reflection"


_MESSAGES = {
    ProviderErrorCode.INVALID_CONFIG: "The model endpoint configuration is invalid",
    ProviderErrorCode.SECRET_UNAVAILABLE: "The model endpoint credential is unavailable",
    ProviderErrorCode.POLICY_DENIED: "The model endpoint is not allowed by egress policy",
    ProviderErrorCode.TIMEOUT: "The model endpoint request timed out",
    ProviderErrorCode.TRANSPORT_FAILURE: "The model endpoint transport failed",
    ProviderErrorCode.UPSTREAM_STATUS: "The model endpoint returned an unexpected status",
    ProviderErrorCode.INVALID_RESPONSE: "The model endpoint response is invalid",
    ProviderErrorCode.REQUEST_TOO_LARGE: "The model request exceeded a limit",
    ProviderErrorCode.RESPONSE_TOO_LARGE: "The model endpoint response exceeded a limit",
    ProviderErrorCode.SECRET_REFLECTION: "The model endpoint response exposed a secret",
}


class ProviderError(Exception):
    """脱敏的 provider 失败：``sent`` 表示请求可能已发往上游，``outcome_unknown`` 表示结果不明。"""

    def __init__(
        self,
        code: ProviderErrorCode,
        *,
        sent: bool,
        outcome_unknown: bool = False,
    ) -> None:
        self.code = ProviderErrorCode(code)
        self.sent = sent
        self.outcome_unknown = outcome_unknown
        super().__init__(_MESSAGES[self.code])


@runtime_checkable
class SecretResolver(Protocol):
    """按引用解析密钥材料；实现不得记录或返回明文以外的任何派生内容。"""

    async def resolve(self, *, reference: str, context: ProviderContext) -> SecretMaterial: ...


@runtime_checkable
class ModelProviderSPI(Protocol):
    """ModelProviderSPI v1 的同步非流式子集；流式、Responses 与 batch 不在本协议内。"""

    provider_id: str
    protocol_version: str

    async def invoke_chat(
        self,
        *,
        binding: EndpointBinding,
        request: ChatRequest,
        context: ProviderContext,
    ) -> ChatResult: ...

    async def embed(
        self,
        *,
        binding: EndpointBinding,
        request: EmbeddingRequest,
        context: ProviderContext,
    ) -> EmbeddingResult: ...

    async def rerank(
        self,
        *,
        binding: EndpointBinding,
        request: RerankRequest,
        context: ProviderContext,
    ) -> RerankResult: ...
