"""direct-model provider：经 F11 egress 直连 OpenAI-compatible 端点。

每次调用恰好一次 ``send_once``：无隐式重试、不跟随重定向（任何非 2xx 含 3xx 都是 upstream_status）。
密钥只经 ``SecretResolver`` 按引用解析；``ProviderError`` 文本固定脱敏，
不含 base_url、密钥或上游正文。
"""

from __future__ import annotations

import asyncio
import os
from collections.abc import Callable
from http import HTTPStatus
from urllib.parse import urlsplit

from ars.plugin_runtime.egress_policy import (
    EgressError,
    EgressErrorCode,
    EgressLimits,
    EgressPolicy,
    EndpointDefinition,
    Header,
    HttpMethod,
    IsolatedHttpPool,
    PinnedTarget,
    PoolKey,
    PoolLease,
    RawHttpResponse,
    Resolver,
    SecretMaterial,
    TransportRequest,
    send_once,
)
from ars.plugin_runtime.l1.executor import ExecutorError
from ars.plugin_runtime.l1.executor.support import assert_no_reflection

from . import _wire
from ._wire import InvalidWire, JsonObject
from .spi import (
    ChatRequest,
    ChatResult,
    EmbeddingRequest,
    EmbeddingResult,
    EndpointBinding,
    ProviderContext,
    ProviderError,
    ProviderErrorCode,
    RerankRequest,
    RerankResult,
    SecretResolver,
)

PROVIDER_ID = "direct-model"
PROTOCOL_VERSION = "1.0.0"
_CHAT_PATH = "/chat/completions"
_EMBEDDINGS_PATH = "/embeddings"
_RERANK_PATH = "/rerank"
_POOL_DOMAIN = "model"
_MAX_CACHED_POLICIES = 256
_DEFAULT_HTTPS_PORT = 443
_BASE_HEADERS: tuple[Header, ...] = (Header("content-type", "application/json"),)

_PRESEND_CODES: dict[EgressErrorCode, ProviderErrorCode] = {
    EgressErrorCode.POLICY_DENIED: ProviderErrorCode.POLICY_DENIED,
    EgressErrorCode.INVALID_TARGET: ProviderErrorCode.INVALID_CONFIG,
    EgressErrorCode.TIMEOUT: ProviderErrorCode.TIMEOUT,
    EgressErrorCode.REQUEST_TOO_LARGE: ProviderErrorCode.REQUEST_TOO_LARGE,
    EgressErrorCode.TOO_MANY_REDIRECTS: ProviderErrorCode.TRANSPORT_FAILURE,
    EgressErrorCode.RESPONSE_TOO_LARGE: ProviderErrorCode.RESPONSE_TOO_LARGE,
    EgressErrorCode.TRANSPORT_FAILURE: ProviderErrorCode.TRANSPORT_FAILURE,
    EgressErrorCode.UNAVAILABLE: ProviderErrorCode.TRANSPORT_FAILURE,
    EgressErrorCode.SECRET_REFLECTION: ProviderErrorCode.SECRET_REFLECTION,
    EgressErrorCode.INVALID_RESPONSE: ProviderErrorCode.INVALID_RESPONSE,
}

_SEND_CODES: dict[EgressErrorCode, ProviderErrorCode] = {
    **_PRESEND_CODES,
    EgressErrorCode.TOO_MANY_REDIRECTS: ProviderErrorCode.UPSTREAM_STATUS,
}

_FAULT_CODES = frozenset({EgressErrorCode.TIMEOUT, EgressErrorCode.TRANSPORT_FAILURE})

__all__ = [
    "PROTOCOL_VERSION",
    "PROVIDER_ID",
    "DirectModelProvider",
    "EgressPolicyCache",
    "EnvironmentSecretProvider",
]


class EnvironmentSecretProvider:
    """默认 ``SecretResolver``：只解析 ``env:VAR_NAME``；变量缺失或为空即 secret_unavailable。"""

    async def resolve(self, *, reference: str, context: ProviderContext) -> SecretMaterial:
        del context
        name = reference.removeprefix("env:")
        if not reference.startswith("env:") or not name:
            raise ProviderError(ProviderErrorCode.INVALID_CONFIG, sent=False)
        value = os.environ.get(name)
        if not value:
            raise ProviderError(ProviderErrorCode.SECRET_UNAVAILABLE, sent=False)
        return SecretMaterial(value)


class EgressPolicyCache:
    """按 base_url 缓存 ``EgressPolicy`` 的有界缓存（单事件循环内使用）。"""

    def __init__(self, *, max_entries: int = _MAX_CACHED_POLICIES) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be positive")
        self._max_entries = max_entries
        self._policies: dict[str, EgressPolicy] = {}

    def obtain(self, key: str, build: Callable[[], EgressPolicy]) -> EgressPolicy:
        policy = self._policies.get(key)
        if policy is None:
            policy = build()
            if len(self._policies) >= self._max_entries:
                del self._policies[next(iter(self._policies))]
            self._policies[key] = policy
        return policy

    def __len__(self) -> int:
        return len(self._policies)


class DirectModelProvider:
    """直连 OpenAI-compatible 端点的 ModelProviderSPI v1 实现。"""

    provider_id = PROVIDER_ID
    protocol_version = PROTOCOL_VERSION

    def __init__(
        self,
        *,
        pool: IsolatedHttpPool,
        limits: EgressLimits,
        secret_resolver: SecretResolver | None = None,
        resolver: Resolver | None = None,
        policy_cache: EgressPolicyCache | None = None,
    ) -> None:
        self._pool = pool
        self._limits = limits
        self._secrets = (
            secret_resolver if secret_resolver is not None else EnvironmentSecretProvider()
        )
        self._resolver = resolver
        self._policies = policy_cache if policy_cache is not None else EgressPolicyCache()

    async def invoke_chat(
        self,
        *,
        binding: EndpointBinding,
        request: ChatRequest,
        context: ProviderContext,
    ) -> ChatResult:
        document = await self._exchange(
            binding=binding,
            context=context,
            path=_CHAT_PATH,
            payload=_wire.chat_payload(binding.provider_model_id, request),
        )
        return _parsed(
            document, lambda item: _wire.parse_chat(item, fallback_model=binding.provider_model_id)
        )

    async def embed(
        self,
        *,
        binding: EndpointBinding,
        request: EmbeddingRequest,
        context: ProviderContext,
    ) -> EmbeddingResult:
        document = await self._exchange(
            binding=binding,
            context=context,
            path=_EMBEDDINGS_PATH,
            payload=_wire.embedding_payload(binding.provider_model_id, request),
        )
        return _parsed(
            document,
            lambda item: _wire.parse_embeddings(
                item,
                fallback_model=binding.provider_model_id,
                dimensions=request.dimensions,
                expected_count=len(request.input),
            ),
        )

    async def rerank(
        self,
        *,
        binding: EndpointBinding,
        request: RerankRequest,
        context: ProviderContext,
    ) -> RerankResult:
        document = await self._exchange(
            binding=binding,
            context=context,
            path=_RERANK_PATH,
            payload=_wire.rerank_payload(binding.provider_model_id, request),
        )
        return _parsed(
            document,
            lambda item: _wire.parse_rerank(item, fallback_model=binding.provider_model_id),
        )

    async def _exchange(
        self,
        *,
        binding: EndpointBinding,
        context: ProviderContext,
        path: str,
        payload: JsonObject,
    ) -> JsonObject:
        deadline = _effective_deadline(context.deadline, self._limits.total_timeout_seconds)
        origin, policy = self._policy(binding)
        url = policy.build_url(origin, path, ())
        body = _encode(payload)
        material = await self._resolve_secret(reference=binding.secret_ref, context=context)
        lease, target = await self._prepare(
            policy=policy, url=url, context=context, deadline=deadline
        )
        sent = False

        def mark_sent() -> None:
            nonlocal sent
            sent = True

        try:
            try:
                response = await send_once(
                    TransportRequest(lease.client, target, _headers(material), body),
                    limits=self._limits,
                    deadline=deadline,
                    on_send=mark_sent,
                )
            except EgressError as error:
                await self._report(lease, error, sent=sent)
                raise _send_error(error, sent=sent) from None
            _check_reflection(response, material)
            if not _is_success(response.status_code):
                raise ProviderError(ProviderErrorCode.UPSTREAM_STATUS, sent=True)
            await lease.report_success()
            try:
                return _wire.parse_document(response.body)
            except InvalidWire:
                raise ProviderError(ProviderErrorCode.INVALID_RESPONSE, sent=True) from None
        finally:
            await lease.release()

    def _policy(self, binding: EndpointBinding) -> tuple[str, EgressPolicy]:
        origin = _validate_binding(binding)
        try:
            policy = self._policies.obtain(
                binding.base_url, lambda: _build_policy(origin, binding.base_url, self._resolver)
            )
        except EgressError:
            raise ProviderError(ProviderErrorCode.INVALID_CONFIG, sent=False) from None
        return origin, policy

    async def _prepare(
        self,
        *,
        policy: EgressPolicy,
        url: str,
        context: ProviderContext,
        deadline: float,
    ) -> tuple[PoolLease, PinnedTarget]:
        try:
            async with asyncio.timeout_at(deadline):
                target = await policy.validate(HttpMethod.POST, url)
                lease = await self._pool.acquire(
                    PoolKey(_POOL_DOMAIN, PROVIDER_ID, context.caller_id, target.host)
                )
        except TimeoutError:
            raise ProviderError(ProviderErrorCode.TIMEOUT, sent=False) from None
        except EgressError as error:
            raise ProviderError(_PRESEND_CODES[error.code], sent=False) from None
        except Exception:
            raise ProviderError(ProviderErrorCode.TRANSPORT_FAILURE, sent=False) from None
        return lease, target

    async def _resolve_secret(self, *, reference: str, context: ProviderContext) -> SecretMaterial:
        try:
            return await self._secrets.resolve(reference=reference, context=context)
        except ProviderError as error:
            raise ProviderError(error.code, sent=False) from None
        except Exception:
            raise ProviderError(ProviderErrorCode.SECRET_UNAVAILABLE, sent=False) from None

    async def _report(self, lease: PoolLease, error: EgressError, *, sent: bool) -> None:
        if sent and error.code in _FAULT_CODES:
            await lease.report_failure()


def _validate_binding(binding: EndpointBinding) -> str:
    if not binding.provider_model_id or not binding.secret_ref or not binding.base_url:
        raise ProviderError(ProviderErrorCode.INVALID_CONFIG, sent=False)
    try:
        parsed = urlsplit(binding.base_url)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        raise ProviderError(ProviderErrorCode.INVALID_CONFIG, sent=False) from None
    if (
        parsed.scheme != "https"
        or host is None
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ProviderError(ProviderErrorCode.INVALID_CONFIG, sent=False)
    host = host.lower()
    authority = f"[{host}]" if ":" in host else host
    return (
        f"https://{authority}"
        if port is None or port == _DEFAULT_HTTPS_PORT
        else f"https://{authority}:{port}"
    )


def _build_policy(origin: str, base_url: str, resolver: Resolver | None) -> EgressPolicy:
    endpoint = EndpointDefinition(
        name=origin,
        base_url=base_url,
        methods=frozenset({HttpMethod.POST}),
        allow_plaintext_secrets=False,
    )
    return EgressPolicy((endpoint,), resolver=resolver)


def _effective_deadline(deadline: float | None, maximum: float) -> float:
    now = asyncio.get_running_loop().time()
    return now + maximum if deadline is None else min(now + maximum, deadline)


def _encode(payload: JsonObject) -> bytes:
    try:
        return _wire.encode_body(payload)
    except ValueError:
        raise ProviderError(ProviderErrorCode.INVALID_CONFIG, sent=False) from None


def _headers(material: SecretMaterial) -> tuple[Header, ...]:
    return (*_BASE_HEADERS, Header("authorization", f"Bearer {material.revealed}"))


def _parsed[T](document: JsonObject, parse: Callable[[JsonObject], T]) -> T:
    try:
        return parse(document)
    except InvalidWire:
        raise ProviderError(ProviderErrorCode.INVALID_RESPONSE, sent=True) from None


def _check_reflection(response: RawHttpResponse, material: SecretMaterial) -> None:
    try:
        assert_no_reflection(response, (material,))
    except ExecutorError:
        raise ProviderError(ProviderErrorCode.SECRET_REFLECTION, sent=True) from None


def _is_success(status_code: int) -> bool:
    return HTTPStatus.OK <= status_code < HTTPStatus.MULTIPLE_CHOICES


def _send_error(error: EgressError, *, sent: bool) -> ProviderError:
    return ProviderError(
        _SEND_CODES[error.code], sent=sent, outcome_unknown=sent and error.outcome_unknown
    )
