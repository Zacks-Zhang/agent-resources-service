from __future__ import annotations

import base64

import pytest

from ars.plugin_runtime.egress_policy import (
    EgressError,
    EgressErrorCode,
    Header,
    HttpMethod,
    RawHttpResponse,
    SecretMaterial,
)
from ars.plugin_runtime.l1.executor import (
    ExecutorError,
    ExecutorErrorCode,
    L1Operation,
    OutputField,
    SecretDestination,
    SecretLocation,
)
from ars.plugin_runtime.l1.executor.support import (
    RenderedRequest as _RenderedRequest,
)
from ars.plugin_runtime.l1.executor.support import (
    apply_secrets as _apply_secrets,
)
from ars.plugin_runtime.l1.executor.support import (
    assert_no_reflection as _assert_no_reflection,
)
from ars.plugin_runtime.l1.executor.support import (
    error_from_egress as _error_from_egress,
)
from ars.plugin_runtime.l1.executor.support import (
    inject_body_secret as _inject_body_secret,
)
from ars.plugin_runtime.l1.executor.support import (
    parse_json as _parse_json,
)
from ars.plugin_runtime.l1.executor.support import (
    pointer as _pointer,
)
from ars.plugin_runtime.l1.executor.support import (
    redirect_method as _redirect_method,
)
from ars.plugin_runtime.l1.executor.support import (
    redirect_url as _redirect_url,
)
from ars.plugin_runtime.l1.executor.support import (
    result_from_http as _result_from_http,
)
from ars.plugin_runtime.l1.executor.support import (
    secret_variants as _secret_variants,
)
from ars.plugin_runtime.l1.renderer import CompiledTemplate
from ars.plugin_runtime.l1.renderer.models import template_digest


def test_json_body_secret_injection_and_pointer_mapping() -> None:
    body = _inject_body_secret(b'{"outer":{"name":"old"}}', ("outer", "token"), "secret")
    assert body == b'{"outer":{"name":"old","token":"secret"}}'
    with pytest.raises(ExecutorError):
        _inject_body_secret(b"not-json", ("token",), "secret")
    with pytest.raises(ExecutorError):
        _inject_body_secret(b"[]", ("token",), "secret")
    with pytest.raises(ExecutorError):
        _inject_body_secret(b"{}", (), "secret")
    with pytest.raises(ExecutorError):
        _inject_body_secret(b"{}", ("missing", "token"), "secret")
    with pytest.raises(ExecutorError) as non_finite:
        _inject_body_secret(b'{"value":1e400}', ("token",), "secret")
    assert non_finite.value.code is ExecutorErrorCode.INVALID_CONFIG
    document = _parse_json('{"items":[{"id":1}]}')
    assert _pointer(document, ("items", "0", "id")) == 1
    with pytest.raises(ExecutorError):
        _parse_json("NaN")
    with pytest.raises(ExecutorError):
        _pointer(document, ("items", "x"))
    with pytest.raises(ExecutorError):
        _pointer(document, ("missing",))


def test_secret_variants_and_reflection_cover_headers_and_body() -> None:
    secret = SecretMaterial("a/b c")
    variants = _secret_variants(secret)
    assert secret.revealed.encode() in variants
    assert base64.b64encode(secret.revealed.encode()) in variants
    _assert_no_reflection(RawHttpResponse(200, (), b"clean"), ())
    with pytest.raises(ExecutorError):
        _assert_no_reflection(
            RawHttpResponse(200, (Header("x-echo", secret.revealed),), b"clean"),
            (secret,),
        )
    with pytest.raises(ExecutorError):
        _assert_no_reflection(
            RawHttpResponse(200, (), secret.revealed.encode()),
            (secret,),
        )


def test_redirect_method_policy_and_egress_error_mapping() -> None:
    assert _redirect_method(HttpMethod.POST, b"{}", 303) == (HttpMethod.GET, None)
    assert _redirect_method(HttpMethod.HEAD, None, 303) == (HttpMethod.HEAD, None)
    assert _redirect_method(HttpMethod.POST, b"{}", 301) == (HttpMethod.GET, None)
    assert _redirect_method(HttpMethod.POST, b"{}", 307) == (HttpMethod.POST, b"{}")
    error = _error_from_egress(EgressError(EgressErrorCode.TIMEOUT, outcome_unknown=True))
    assert error.code is ExecutorErrorCode.TIMEOUT
    assert error.outcome_unknown
    with pytest.raises(ExecutorError) as malformed_location:
        _redirect_url("https://api.example.test/v1", "http://[zzz]/")
    assert malformed_location.value.code is ExecutorErrorCode.INVALID_RESPONSE


def test_result_mapping_and_unicode_response_fail_closed() -> None:
    template = CompiledTemplate(source="", digest=template_digest(""), ast_nodes=0)
    operation = L1Operation(
        operation_id="read",
        method=HttpMethod.GET,
        endpoint="api",
        path_template=template,
        query_templates=(),
        header_templates=(),
        body_template=None,
        secrets=(),
        allowed_statuses=(200,),
        output=(OutputField(name="id", pointer=("id",)),),
    )
    result = _result_from_http(
        operation,
        RawHttpResponse(200, (), b'{"id":"u-1"}'),
    )
    assert result.structured_content == {"id": "u-1"}
    with pytest.raises(ExecutorError):
        _result_from_http(operation, RawHttpResponse(200, (), b"\xff"))
    with pytest.raises(ExecutorError):
        _result_from_http(operation, RawHttpResponse(200, (), b"{}"))
    with pytest.raises(ExecutorError):
        _result_from_http(operation, RawHttpResponse(200, (), b"not-json"))
    with pytest.raises(ExecutorError) as non_finite:
        _result_from_http(
            operation,
            RawHttpResponse(200, (), b'{"id":1e400}'),
        )
    assert non_finite.value.code is ExecutorErrorCode.INVALID_RESPONSE
    with pytest.raises(ExecutorError) as empty_200:
        _result_from_http(operation, RawHttpResponse(200, (), b""))
    assert empty_200.value.code is ExecutorErrorCode.INVALID_RESPONSE


def test_apply_secrets_skips_other_origin_and_rejects_missing_body() -> None:
    template = CompiledTemplate(source="", digest=template_digest(""), ast_nodes=0)
    binding = SecretDestination(
        reference="key",
        location=SecretLocation.HEADER,
        name="authorization",
        allowed_origin="https://allowed.example.test",
    )
    operation = L1Operation(
        operation_id="read",
        method=HttpMethod.GET,
        endpoint="api",
        path_template=template,
        query_templates=(),
        header_templates=(),
        body_template=None,
        secrets=(binding,),
        allowed_statuses=(200,),
        output=(OutputField(name="id", pointer=("id",)),),
    )
    request = _RenderedRequest(HttpMethod.GET, "https://api.example.test", (), None)
    headers, body = _apply_secrets(
        request,
        operation,
        "https://other.example.test",
        {"key": SecretMaterial("value")},
        eligible=True,
    )
    assert headers == ()
    assert body is None
    body_binding = SecretDestination(
        reference="key",
        location=SecretLocation.BODY,
        name="body",
        body_path=("token",),
        allowed_origin="https://api.example.test",
    )
    unsafe = L1Operation(
        operation_id="write",
        method=HttpMethod.POST,
        endpoint="api",
        path_template=template,
        query_templates=(),
        header_templates=(),
        body_template=template,
        secrets=(body_binding,),
        allowed_statuses=(200,),
        output=(OutputField(name="id", pointer=("id",)),),
    )
    headers, body = _apply_secrets(
        request,
        unsafe,
        "https://api.example.test",
        {"key": SecretMaterial("value")},
        eligible=True,
    )
    assert headers == ()
    assert body is None
