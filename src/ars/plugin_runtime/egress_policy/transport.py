from __future__ import annotations

import asyncio
import zlib
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass

import httpx

from .errors import EgressError, EgressErrorCode
from .models import EgressLimits, Header, HttpMethod, PinnedTarget, RawHttpResponse

_HOP_BY_HOP = frozenset(
    {
        "accept-encoding",
        "connection",
        "content-length",
        "host",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_BODYLESS_STATUSES = frozenset({204, 304})
_ASCII_CONTROL_LIMIT = 32
_LATIN1_MAX = 255


@dataclass(frozen=True, slots=True, repr=False)
class TransportRequest:
    client: httpx.AsyncClient
    target: PinnedTarget
    headers: tuple[Header, ...]
    body: bytes | None


def remaining_seconds(deadline: float | None, default: float) -> float:
    if deadline is None:
        return default
    remaining = deadline - asyncio.get_running_loop().time()
    if remaining <= 0:
        raise EgressError(EgressErrorCode.TIMEOUT)
    return min(default, remaining)


def safe_request_headers(target: PinnedTarget, headers: Iterable[Header]) -> tuple[Header, ...]:
    result: list[Header] = []
    for header in headers:
        normalized = header.name.strip().lower()
        if not normalized:
            raise EgressError(EgressErrorCode.INVALID_TARGET)
        if normalized in _HOP_BY_HOP:
            continue
        if any(
            ord(character) < _ASCII_CONTROL_LIMIT or ord(character) > _LATIN1_MAX
            for character in header.value
        ):
            raise EgressError(EgressErrorCode.INVALID_TARGET)
        result.append(Header(normalized, header.value))
    result.append(Header("host", target.host_header))
    return tuple(result)


def _decompress_gzip(raw: bytes, limit: int) -> bytes:
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        output = decoder.decompress(raw, limit + 1)
    except zlib.error as error:
        raise EgressError(EgressErrorCode.INVALID_RESPONSE) from error
    if len(output) > limit or decoder.unconsumed_tail:
        raise EgressError(EgressErrorCode.RESPONSE_TOO_LARGE)
    if not decoder.eof or decoder.unused_data:
        raise EgressError(EgressErrorCode.INVALID_RESPONSE)
    return output


def _decode_content(headers: Sequence[Header], raw: bytes, limits: EgressLimits) -> bytes:
    if not raw:
        return raw
    encodings = [
        header.value.strip().lower()
        for header in headers
        if header.name.lower() == "content-encoding"
    ]
    if not encodings or encodings == ["identity"]:
        return raw
    if encodings == ["gzip"]:
        return _decompress_gzip(raw, limits.max_decompressed_body_bytes)
    raise EgressError(EgressErrorCode.INVALID_RESPONSE)


def _header_size(headers: Sequence[Header]) -> int:
    return sum(
        len(header.name.encode("latin-1")) + len(header.value.encode("latin-1")) + 4
        for header in headers
    )


def _validate_declared_length(
    response: httpx.Response,
    limits: EgressLimits,
    method: HttpMethod,
) -> None:
    bodyless = method is HttpMethod.HEAD or response.status_code in _BODYLESS_STATUSES
    content_length = response.headers.get_list("content-length")
    if not content_length:
        return
    try:
        declared_values = {int(value) for value in content_length}
    except ValueError as error:
        raise EgressError(EgressErrorCode.INVALID_RESPONSE) from error
    if len(declared_values) != 1:
        raise EgressError(EgressErrorCode.INVALID_RESPONSE)
    declared = declared_values.pop()
    if declared < 0:
        raise EgressError(EgressErrorCode.INVALID_RESPONSE)
    if not bodyless and declared > limits.max_response_body_bytes:
        raise EgressError(EgressErrorCode.RESPONSE_TOO_LARGE)


async def _read_body(
    response: httpx.Response,
    limits: EgressLimits,
    method: HttpMethod,
) -> bytes:
    bodyless = method is HttpMethod.HEAD or response.status_code in _BODYLESS_STATUSES
    _validate_declared_length(response, limits, method)
    if bodyless:
        return b""
    if response.is_stream_consumed:
        if len(response.content) > limits.max_response_body_bytes:
            raise EgressError(EgressErrorCode.RESPONSE_TOO_LARGE)
        return response.content
    body = bytearray()
    async for chunk in response.aiter_raw():
        if len(body) + len(chunk) > limits.max_response_body_bytes:
            raise EgressError(EgressErrorCode.RESPONSE_TOO_LARGE)
        body.extend(chunk)
    return bytes(body)


async def send_once(
    request_value: TransportRequest,
    *,
    limits: EgressLimits,
    deadline: float | None = None,
    on_send: Callable[[], None] | None = None,
) -> RawHttpResponse:
    client = request_value.client
    target = request_value.target
    headers = request_value.headers
    body = request_value.body
    if body is not None and len(body) > limits.max_request_body_bytes:
        raise EgressError(EgressErrorCode.REQUEST_TOO_LARGE)
    timeout_seconds = remaining_seconds(deadline, limits.total_timeout_seconds)
    request_headers = safe_request_headers(target, headers)
    timeout = httpx.Timeout(
        connect=min(timeout_seconds, limits.connect_timeout_seconds),
        read=timeout_seconds,
        write=timeout_seconds,
        pool=timeout_seconds,
    )
    try:
        request = client.build_request(
            target.method.value,
            target.connect_url,
            headers=[(item.name, item.value) for item in request_headers],
            content=body,
            extensions={"sni_hostname": target.sni_hostname, "timeout": timeout.as_dict()},
        )
        async with asyncio.timeout(timeout_seconds):
            if on_send is not None:
                on_send()
            response = await client.send(
                request,
                stream=True,
                follow_redirects=False,
            )
            try:
                received_headers = tuple(
                    Header(name.lower(), value) for name, value in response.headers.multi_items()
                )
                if _header_size(received_headers) > limits.max_response_header_bytes:
                    raise EgressError(EgressErrorCode.RESPONSE_TOO_LARGE)
                raw = await _read_body(response, limits, target.method)
                decoded = _decode_content(received_headers, raw, limits)
                return RawHttpResponse(response.status_code, received_headers, decoded)
            finally:
                await response.aclose()
    except TimeoutError as error:
        raise EgressError(
            EgressErrorCode.TIMEOUT,
            outcome_unknown=target.method.has_side_effect,
        ) from error
    except httpx.TimeoutException as error:
        raise EgressError(
            EgressErrorCode.TIMEOUT,
            outcome_unknown=target.method.has_side_effect,
        ) from error
    except httpx.RemoteProtocolError as error:
        raise EgressError(
            EgressErrorCode.INVALID_RESPONSE,
            outcome_unknown=target.method.has_side_effect,
        ) from error
    except (UnicodeError, ValueError) as error:
        raise EgressError(EgressErrorCode.INVALID_TARGET) from error
    except httpx.HTTPError as error:
        raise EgressError(
            EgressErrorCode.TRANSPORT_FAILURE,
            outcome_unknown=target.method.has_side_effect,
        ) from error
