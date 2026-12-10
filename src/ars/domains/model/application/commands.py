"""模型域应用命令：全部 frozen+slots+kw_only，并在构造时执行领域校验。

校验失败抛 ModelError 子类，使两个协议适配器能直接映射为各自的错误 envelope；
``execution_mode=async`` 在任何写入之前被拒绝。命令的稳定映射用于幂等 request hash，
其中 ``None`` 保留为 null，因此省略与显式 null 的区分由适配器的 schema 决定。
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

from ars.domains.model.domain.errors import ExecutionModeUnsupported, InvalidRequest
from ars.domains.model.domain.models import (
    Model,
    ModelCapabilities,
    ModelEndpoint,
    RouteCandidate,
    RoutePolicy,
)
from ars.domains.model.providers.spi import ChatMessage, EncodingFormat

PROVIDER_ID = "direct-model"
_ROLES = frozenset({"system", "user", "assistant"})
_ENCODINGS = frozenset({"float", "base64"})
_MAX_INPUTS = 2048
_MAX_STOP = 4
_USER_LIMIT = 255


class ExecutionMode(StrEnum):
    SYNC = "sync"
    ASYNC = "async"


def ensure_sync(mode: ExecutionMode) -> None:
    """只接受 sync；async 明确拒绝且不触发任何写入。"""

    if mode == ExecutionMode.ASYNC:
        raise ExecutionModeUnsupported()
    if mode != ExecutionMode.SYNC:
        raise InvalidRequest("execution_mode must be sync or async")


@dataclass(frozen=True, slots=True, kw_only=True)
class RegisterModel:
    model_id: str
    display_name: str
    capabilities: ModelCapabilities
    max_context_tokens: int
    max_output_tokens: int

    def __post_init__(self) -> None:
        _validate("register_model", self.to_model)

    def to_model(self) -> Model:
        return Model(
            model_id=self.model_id,
            display_name=self.display_name,
            capabilities=self.capabilities,
            max_context_tokens=self.max_context_tokens,
            max_output_tokens=self.max_output_tokens,
        )

    def request_mapping(self) -> dict[str, object]:
        return {
            "model_id": self.model_id,
            "display_name": self.display_name,
            "capabilities": capabilities_mapping(self.capabilities),
            "max_context_tokens": self.max_context_tokens,
            "max_output_tokens": self.max_output_tokens,
        }


@dataclass(frozen=True, slots=True, kw_only=True)
class RegisterEndpoint:
    endpoint_id: str
    model_id: str
    provider_model_id: str
    base_url: str
    secret_ref: str
    data_region: str

    def __post_init__(self) -> None:
        _validate("register_endpoint", self.to_endpoint)

    def to_endpoint(self) -> ModelEndpoint:
        return ModelEndpoint(
            endpoint_id=self.endpoint_id,
            model_id=self.model_id,
            provider_id=PROVIDER_ID,
            provider_model_id=self.provider_model_id,
            base_url=self.base_url,
            secret_ref=self.secret_ref,
            data_region=self.data_region,
        )

    def request_mapping(self) -> dict[str, object]:
        return {
            "endpoint_id": self.endpoint_id,
            "model_id": self.model_id,
            "provider_model_id": self.provider_model_id,
            "base_url": self.base_url,
            "secret_ref": self.secret_ref,
            "data_region": self.data_region,
        }


@dataclass(frozen=True, slots=True, kw_only=True)
class PublishRoute:
    model_id: str
    candidates: tuple[RouteCandidate, ...]
    policy: RoutePolicy

    def __post_init__(self) -> None:
        if not self.candidates:
            raise InvalidRequest("candidates must not be empty")
        if any(not isinstance(candidate, RouteCandidate) for candidate in self.candidates):
            raise InvalidRequest("candidates must be route candidates")
        if not isinstance(self.policy, RoutePolicy):
            raise InvalidRequest("policy must be a route policy")

    def request_mapping(self) -> dict[str, object]:
        return {
            "model_id": self.model_id,
            "candidates": [
                {"endpoint_id": candidate.endpoint_id, "weight": candidate.weight}
                for candidate in self.candidates
            ],
            "policy": {
                "allow_failover": self.policy.allow_failover,
                "data_region": self.policy.data_region,
            },
        }


@dataclass(frozen=True, slots=True, kw_only=True)
class ChatCompletion:
    alias: str
    execution_mode: ExecutionMode
    messages: tuple[ChatMessage, ...]
    max_completion_tokens: int | None
    temperature: float | None
    top_p: float | None
    frequency_penalty: float | None
    presence_penalty: float | None
    stop: tuple[str, ...] | None
    user: str | None

    def __post_init__(self) -> None:
        ensure_sync(self.execution_mode)
        if not self.messages:
            raise InvalidRequest("messages must not be empty")
        for message in self.messages:
            if not isinstance(message, ChatMessage) or message.role not in _ROLES:
                raise InvalidRequest("messages must carry a system, user or assistant role")
            _text(message.content, "messages content")
        _positive_or_none(self.max_completion_tokens, "max_completion_tokens")
        _range(self.temperature, 0.0, 2.0, "temperature")
        _range(self.top_p, 0.0, 1.0, "top_p")
        _range(self.frequency_penalty, -2.0, 2.0, "frequency_penalty")
        _range(self.presence_penalty, -2.0, 2.0, "presence_penalty")
        if self.stop is not None:
            if not 0 < len(self.stop) <= _MAX_STOP:
                raise InvalidRequest(f"stop must carry between 1 and {_MAX_STOP} strings")
            for item in self.stop:
                _text(item, "stop")
        _user(self.user)

    def request_mapping(self) -> dict[str, object]:
        return {
            "alias": self.alias,
            "execution_mode": self.execution_mode.value,
            "messages": [
                {"role": message.role, "content": message.content} for message in self.messages
            ],
            "max_completion_tokens": self.max_completion_tokens,
            "temperature": self.temperature,
            "top_p": self.top_p,
            "frequency_penalty": self.frequency_penalty,
            "presence_penalty": self.presence_penalty,
            "stop": list(self.stop) if self.stop is not None else None,
            "user": self.user,
        }


@dataclass(frozen=True, slots=True, kw_only=True)
class Embedding:
    alias: str
    execution_mode: ExecutionMode
    input: tuple[str, ...]
    dimensions: int | None
    encoding_format: EncodingFormat
    user: str | None

    def __post_init__(self) -> None:
        ensure_sync(self.execution_mode)
        _inputs(self.input)
        _positive_or_none(self.dimensions, "dimensions")
        if self.encoding_format not in _ENCODINGS:
            raise InvalidRequest("encoding_format must be float or base64")
        _user(self.user)

    def request_mapping(self) -> dict[str, object]:
        return {
            "alias": self.alias,
            "execution_mode": self.execution_mode.value,
            "input": list(self.input),
            "dimensions": self.dimensions,
            "encoding_format": self.encoding_format,
            "user": self.user,
        }


@dataclass(frozen=True, slots=True, kw_only=True)
class Rerank:
    alias: str
    execution_mode: ExecutionMode
    query: str
    documents: tuple[str, ...]
    top_n: int | None
    user: str | None

    def __post_init__(self) -> None:
        ensure_sync(self.execution_mode)
        _text(self.query, "query")
        _inputs(self.documents, name="documents")
        _positive_or_none(self.top_n, "top_n")
        if self.top_n is not None and self.top_n > len(self.documents):
            raise InvalidRequest("top_n must not exceed the number of documents")
        _user(self.user)

    def request_mapping(self) -> dict[str, object]:
        return {
            "alias": self.alias,
            "execution_mode": self.execution_mode.value,
            "query": self.query,
            "documents": list(self.documents),
            "top_n": self.top_n,
            "user": self.user,
        }


def capabilities_mapping(capabilities: ModelCapabilities) -> dict[str, bool]:
    return {
        "chat": capabilities.chat,
        "tools": capabilities.tools,
        "vision": capabilities.vision,
        "embedding": capabilities.embedding,
        "rerank": capabilities.rerank,
        "json_schema": capabilities.json_schema,
        "stream": capabilities.stream,
    }


def _validate(action: str, build: Callable[[], object]) -> None:
    try:
        build()
    except (ValueError, TypeError) as error:
        raise InvalidRequest(f"{action} request is invalid: {error}") from None


def _text(value: object, name: str) -> None:
    """正文只要求非空白且不含 NUL；首尾空白属于合法内容，不裁剪。"""

    if not isinstance(value, str) or not value.strip() or "\0" in value:
        raise InvalidRequest(f"{name} must be a non-blank string without NUL")


def _inputs(values: tuple[str, ...], *, name: str = "input") -> None:
    if not values or len(values) > _MAX_INPUTS:
        raise InvalidRequest(f"{name} must carry between 1 and {_MAX_INPUTS} strings")
    for value in values:
        _text(value, name)


def _positive_or_none(value: int | None, name: str) -> None:
    if value is not None and (isinstance(value, bool) or not isinstance(value, int) or value < 1):
        raise InvalidRequest(f"{name} must be a positive integer")


def _range(value: float | None, low: float, high: float, name: str) -> None:
    if value is not None and (
        isinstance(value, bool) or not isinstance(value, (int, float)) or not low <= value <= high
    ):
        raise InvalidRequest(f"{name} must be a number between {low} and {high}")


def _user(value: str | None) -> None:
    if value is not None and (
        not isinstance(value, str) or len(value) > _USER_LIMIT or "\x00" in value
    ):
        raise InvalidRequest(f"user must be a string of at most {_USER_LIMIT} characters")
