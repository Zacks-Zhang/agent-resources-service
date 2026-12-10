"""模型域运行时端口：时钟、密钥解析、admission 与协议无关的响应渲染。"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Protocol, runtime_checkable

from ..domain.errors import ModelError
from ..domain.models import HEADER_NAME, IDENTIFIER, PROBLEM_STATUS, ModelInvocation
from ..domain.scope import CallerScope

_ACCOUNT_LIMIT = 128

if TYPE_CHECKING:
    from ars.domains.model.providers.spi import (
        ChatResult,
        EmbeddingResult,
        EncodingFormat,
        RerankResult,
    )


@runtime_checkable
class Clock(Protocol):
    def now(self) -> datetime: ...

    def monotonic(self) -> float: ...


@runtime_checkable
class SecretResolver(Protocol):
    """把 secret_ref（如 env:NAME）解析为密钥材料；解析结果绝不进入日志、事件或响应。"""

    async def resolve(self, *, secret_ref: str) -> str: ...


@dataclass(frozen=True, slots=True, kw_only=True)
class AdmissionRequest:
    """一次调用的 admission 输入；provider_account 由 ModelEndpoint.provider_account 给出。"""

    scope: CallerScope
    alias: str
    endpoint_id: str
    provider_account: str
    model_id: str
    request_id: str
    max_completion_tokens: int
    deadline: float | None

    def __post_init__(self) -> None:
        if not isinstance(self.scope, CallerScope):
            raise TypeError("scope must be a CallerScope")
        for name in ("alias", "endpoint_id", "model_id", "request_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or IDENTIFIER.fullmatch(value) is None:
                raise ValueError(f"{name} is not a safe identifier")
        if (
            not isinstance(self.provider_account, str)
            or not 1 <= len(self.provider_account) <= _ACCOUNT_LIMIT
        ):
            raise ValueError("provider_account must be a digest of at most 128 characters")
        if (
            isinstance(self.max_completion_tokens, bool)
            or not isinstance(self.max_completion_tokens, int)
            or self.max_completion_tokens < 1
        ):
            raise ValueError("max_completion_tokens must be a positive integer")
        if self.deadline is not None and (
            isinstance(self.deadline, bool) or not isinstance(self.deadline, (int, float))
        ):
            raise ValueError("deadline must be a monotonic timestamp or None")


@runtime_checkable
class AdmissionLease(Protocol):
    """释放本次调用占用的 caller/endpoint 并发槽位与 caller token 预算。"""

    async def release(self) -> None: ...


@runtime_checkable
class AdmissionPort(Protocol):
    """限流覆盖 caller、alias、provider account、模型配额、并发与 caller token 预算。

    任一维度超限抛 RateLimited(retry_after_ms)；admit 成功后必须 release。
    """

    async def admit(self, request: AdmissionRequest) -> AdmissionLease: ...


@runtime_checkable
class CircuitPort(Protocol):
    """熔断按 endpoint：allows=false 时调用方必须跳过该候选并读取 retry_after_ms。

    allows=true 可能是一次半开探测权；探测请求未真正触达上游（admission 失败、非
    ProviderError 的异常）时必须调用 abort_probe 归还探测权，否则该 endpoint 会一直 503。
    """

    def allows(self, scope: CallerScope, endpoint_id: str) -> bool: ...

    def retry_after_ms(self, scope: CallerScope, endpoint_id: str) -> int | None: ...

    async def record_success(self, scope: CallerScope, endpoint_id: str) -> None: ...

    async def record_failure(self, scope: CallerScope, endpoint_id: str, *, sent: bool) -> None: ...

    def abort_probe(self, scope: CallerScope, endpoint_id: str) -> None:
        """释放未被上游处理的半开探测权：不计失败，不改变熔断窗口；其他状态下为无操作。"""
        ...


@dataclass(frozen=True, slots=True, kw_only=True)
class RenderedResponse:
    """协议适配器输出：HTTP 状态、原响应字节与白名单头；幂等重放原样返回。"""

    status_code: int
    body: bytes
    headers: Mapping[str, str]

    def __post_init__(self) -> None:
        if (
            isinstance(self.status_code, bool)
            or not isinstance(self.status_code, int)
            or self.status_code not in PROBLEM_STATUS
        ):
            raise ValueError("status_code must be an HTTP status")
        if not isinstance(self.body, bytes):
            raise TypeError("body must be bytes")
        headers = dict(self.headers)
        if any(
            not isinstance(key, str)
            or HEADER_NAME.fullmatch(key) is None
            or key != key.lower()
            or not isinstance(value, str)
            for key, value in headers.items()
        ):
            raise ValueError("headers must map lowercase header names to strings")
        object.__setattr__(self, "headers", headers)


@runtime_checkable
class InvocationRenderer(Protocol):
    """同一 application contract 的两个协议适配器：原生视图与 OpenAI 形状。"""

    def render_chat(self, invocation: ModelInvocation, result: ChatResult) -> RenderedResponse: ...

    def render_embeddings(
        self,
        invocation: ModelInvocation,
        result: EmbeddingResult,
        *,
        encoding_format: EncodingFormat,
    ) -> RenderedResponse: ...

    def render_rerank(
        self, invocation: ModelInvocation, result: RerankResult
    ) -> RenderedResponse: ...

    def render_error(self, error: ModelError) -> RenderedResponse: ...
