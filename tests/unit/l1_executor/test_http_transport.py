from __future__ import annotations

import asyncio
import gzip
from dataclasses import dataclass

import httpx
import pytest

from ars.plugin_runtime.egress_policy import (
    EgressError,
    EgressErrorCode,
    EgressLimits,
    Header,
    HttpMethod,
    PinnedTarget,
    TransportRequest,
    send_once,
)


def target(method: HttpMethod = HttpMethod.GET) -> PinnedTarget:
    return PinnedTarget(
        requested_url="https://api.example.test/v1",
        connect_url="https://8.8.8.8/v1",
        origin="https://api.example.test",
        host="api.example.test",
        host_header="api.example.test",
        sni_hostname="api.example.test",
        ip_address="8.8.8.8",
        method=method,
    )


@dataclass(frozen=True)
class CallOptions:
    method: HttpMethod = HttpMethod.GET
    headers: tuple[Header, ...] = ()
    body: bytes | None = None
    limits: EgressLimits | None = None
    deadline: float | None = None


async def call(handler, options: CallOptions | None = None):
    options = options or CallOptions()
    client = httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        trust_env=False,
        follow_redirects=False,
    )
    try:
        return await send_once(
            TransportRequest(client, target(options.method), options.headers, options.body),
            limits=options.limits or EgressLimits(),
            deadline=options.deadline,
        )
    finally:
        await client.aclose()


class StaticStream(httpx.AsyncByteStream):
    def __init__(self, body: bytes) -> None:
        self.body = body

    async def __aiter__(self):
        yield self.body


def make_response(
    status: int = 200,
    *,
    body: bytes = b"",
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    return httpx.Response(status, headers=headers, stream=StaticStream(body))


@pytest.mark.asyncio
async def test_pinned_url_keeps_host_and_sni_and_strips_hop_headers() -> None:
    observed: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        observed["url"] = str(request.url)
        observed["host"] = request.headers["host"]
        observed["sni"] = request.extensions["sni_hostname"]
        observed["accept"] = request.headers["accept"]
        return make_response(body=b"ok")

    response = await call(
        handler,
        CallOptions(
            headers=(Header("Connection", "keep-alive"), Header("Accept", "*/*")),
        ),
    )
    assert response.body == b"ok"
    assert observed == {
        "url": "https://8.8.8.8/v1",
        "host": "api.example.test",
        "sni": "api.example.test",
        "accept": "*/*",
    }


@pytest.mark.asyncio
async def test_gzip_is_decoded_under_separate_limit() -> None:
    raw = gzip.compress(b"hello")

    def handler(request: httpx.Request) -> httpx.Response:
        del request
        return make_response(body=raw, headers={"content-encoding": "gzip"})

    response = await call(
        handler,
        CallOptions(limits=EgressLimits(max_decompressed_body_bytes=5)),
    )
    assert response.body == b"hello"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("raw", "encoding", "code"),
    [
        (gzip.compress(b"too large"), "gzip", EgressErrorCode.RESPONSE_TOO_LARGE),
        (b"not-gzip", "gzip", EgressErrorCode.INVALID_RESPONSE),
        (gzip.compress(b"ok") + b"junk", "gzip", EgressErrorCode.INVALID_RESPONSE),
        (b"compressed", "br", EgressErrorCode.INVALID_RESPONSE),
        (b"identity", "identity", None),
    ],
)
async def test_compression_failures_are_bounded_and_sanitized(
    raw: bytes,
    encoding: str,
    code: EgressErrorCode | None,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        del request
        return make_response(body=raw, headers={"content-encoding": encoding})

    if code is None:
        assert (await call(handler)).body == raw
        return
    with pytest.raises(EgressError) as raised:
        await call(
            handler,
            CallOptions(limits=EgressLimits(max_decompressed_body_bytes=3)),
        )
    assert raised.value.code is code


@pytest.mark.asyncio
async def test_header_and_declared_body_limits_fail_before_returning() -> None:
    def header_handler(request: httpx.Request) -> httpx.Response:
        del request
        return make_response(body=b"ok", headers={"x-large": "x" * 40})

    with pytest.raises(EgressError) as header_error:
        await call(
            header_handler,
            CallOptions(limits=EgressLimits(max_response_header_bytes=10)),
        )
    assert header_error.value.code is EgressErrorCode.RESPONSE_TOO_LARGE

    def body_handler(request: httpx.Request) -> httpx.Response:
        del request
        return make_response(body=b"ok", headers={"content-length": "20"})

    with pytest.raises(EgressError) as body_error:
        await call(
            body_handler,
            CallOptions(limits=EgressLimits(max_response_body_bytes=2)),
        )
    assert body_error.value.code is EgressErrorCode.RESPONSE_TOO_LARGE


class SlowStream(httpx.AsyncByteStream):
    async def __aiter__(self):
        await asyncio.sleep(1)
        yield b"late"


@pytest.mark.asyncio
async def test_timeout_and_transport_errors_are_classified_and_known_side_effects() -> None:
    def slow(request: httpx.Request) -> httpx.Response:
        del request
        return httpx.Response(200, stream=SlowStream())

    with pytest.raises(EgressError) as timeout:
        await call(
            slow,
            CallOptions(
                method=HttpMethod.POST,
                body=b"{}",
                limits=EgressLimits(
                    total_timeout_seconds=0.01,
                    connect_timeout_seconds=0.01,
                ),
            ),
        )
    assert timeout.value.code is EgressErrorCode.TIMEOUT
    assert timeout.value.outcome_unknown

    def broken(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("upstream reflected-secret", request=request)

    with pytest.raises(EgressError) as failure:
        await call(broken)
    assert failure.value.code is EgressErrorCode.TRANSPORT_FAILURE
    assert "reflected-secret" not in str(failure.value)

    def read_timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("read timeout", request=request)

    with pytest.raises(EgressError) as read_failure:
        await call(read_timeout)
    assert read_failure.value.code is EgressErrorCode.TIMEOUT


@pytest.mark.asyncio
async def test_request_limits_invalid_headers_deadline_and_content_length() -> None:
    def ok(request: httpx.Request) -> httpx.Response:
        del request
        return make_response(body=b"ok")

    with pytest.raises(EgressError) as request_size:
        await call(
            ok,
            CallOptions(
                body=b"too large",
                limits=EgressLimits(max_request_body_bytes=2),
            ),
        )
    assert request_size.value.code is EgressErrorCode.REQUEST_TOO_LARGE
    with pytest.raises(EgressError):
        await call(ok, CallOptions(headers=(Header("x-bad", "a\r\nb"),)))
    with pytest.raises(EgressError):
        await call(ok, CallOptions(headers=(Header("", "value"),)))

    with pytest.raises(EgressError) as expired:
        await call(ok, CallOptions(deadline=asyncio.get_running_loop().time() - 1))
    assert expired.value.code is EgressErrorCode.TIMEOUT

    def malformed(request: httpx.Request) -> httpx.Response:
        del request
        return make_response(body=b"ok", headers={"content-length": "not-a-number"})

    with pytest.raises(EgressError) as invalid:
        await call(malformed)
    assert invalid.value.code is EgressErrorCode.INVALID_RESPONSE

    def negative(request: httpx.Request) -> httpx.Response:
        del request
        return make_response(body=b"ok", headers={"content-length": "-1"})

    with pytest.raises(EgressError) as negative_length:
        await call(negative)
    assert negative_length.value.code is EgressErrorCode.INVALID_RESPONSE

    def conflicting(request: httpx.Request) -> httpx.Response:
        del request
        return httpx.Response(
            200,
            headers=[("content-length", "1"), ("content-length", "2")],
            stream=StaticStream(b"ok"),
        )

    with pytest.raises(EgressError) as conflict:
        await call(conflicting)
    assert conflict.value.code is EgressErrorCode.INVALID_RESPONSE


@pytest.mark.asyncio
async def test_request_build_unicode_error_is_invalid_target(monkeypatch) -> None:
    client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda request: httpx.Response(200)),
        trust_env=False,
        follow_redirects=False,
    )

    def fail_build(*args, **kwargs):
        del args, kwargs
        raise UnicodeEncodeError("latin-1", "bad", 0, 1, "illegal")

    monkeypatch.setattr(client, "build_request", fail_build)
    try:
        with pytest.raises(EgressError) as invalid:
            await send_once(
                TransportRequest(client, target(), (), None),
                limits=EgressLimits(),
            )
    finally:
        await client.aclose()
    assert invalid.value.code is EgressErrorCode.INVALID_TARGET


@pytest.mark.asyncio
async def test_streamed_and_consumed_body_over_limit_fail_closed() -> None:
    def streamed(request: httpx.Request) -> httpx.Response:
        del request
        return make_response(body=b"too large")

    with pytest.raises(EgressError) as streamed_error:
        await call(streamed, CallOptions(limits=EgressLimits(max_response_body_bytes=2)))
    assert streamed_error.value.code is EgressErrorCode.RESPONSE_TOO_LARGE

    def consumed(request: httpx.Request) -> httpx.Response:
        del request
        value = httpx.Response(200, content=b"too large")
        del value.headers["content-length"]
        return value

    with pytest.raises(EgressError) as consumed_error:
        await call(consumed, CallOptions(limits=EgressLimits(max_response_body_bytes=2)))
    assert consumed_error.value.code is EgressErrorCode.RESPONSE_TOO_LARGE
