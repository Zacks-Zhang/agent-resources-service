from __future__ import annotations

from collections.abc import Callable
from copy import deepcopy
from http import HTTPStatus
from typing import Any

import pytest
from raw_vectors import request_vector, result_vector

from ars.domains.mcp.protocol import core, tasks
from ars.domains.mcp.protocol.raw_headers import (
    CLIENT_CAPABILITIES_META,
    PROTOCOL_VERSION_META,
    TASKS_EXTENSION,
    RawProtocolError,
    decode_mcp_name,
    encode_mcp_name,
    parse_raw_json,
    tasks_declared,
    validate_http_request,
    validate_modern_request,
)
from ars.domains.mcp.protocol.raw_results import classify_result as classify_raw_result
from ars.domains.mcp.protocol.raw_results import validate_content_block
from ars.domains.mcp.protocol.typed import classify_result as classify_typed_result
from ars.domains.mcp.protocol.typed import parse_content_block as parse_typed_content_block


def _raw_error(code: int, identity: str, operation: Callable[[], Any]) -> RawProtocolError:
    with pytest.raises(RawProtocolError) as caught:
        operation()
    assert caught.value.code == code
    assert caught.value.identity == identity
    return caught.value


def _request(name: str = "discover") -> dict[str, Any]:
    return request_vector(name)[0]


def _result(name: str) -> dict[str, Any]:
    return result_vector(name)["value"]


def _discover() -> dict[str, Any]:
    return _result("discover_complete")


def _classify(value: Any, method: str = "tools/call", request: Any = None) -> Any:
    return classify_raw_result(value, method=method, request=request)


def test_jsonrpc_error_envelope_preserves_request_id_and_optional_data() -> None:
    bare = RawProtocolError(-32600, "bad request", identity="InvalidRequest")
    assert bare.as_jsonrpc("request-1") == {
        "jsonrpc": "2.0",
        "id": "request-1",
        "error": {"code": -32600, "message": "bad request"},
    }

    detailed = RawProtocolError(
        -32602,
        "bad params",
        identity="InvalidParams",
        data={"field": "name"},
    )
    assert detailed.as_jsonrpc(7)["error"]["data"] == {"field": "name"}


@pytest.mark.parametrize("raw", ["NaN", "Infinity", "-Infinity", b"\xff"])
def test_raw_json_rejects_non_json_numbers_and_invalid_utf8(raw: str | bytes) -> None:
    _raw_error(-32700, "ParseError", lambda: parse_raw_json(raw))


@pytest.mark.parametrize(
    ("mutation", "code", "identity", "message"),
    [
        ("params_list", -32602, "InvalidParams", "params must be an object"),
        ("meta_list", -32602, "InvalidParams", "params._meta must be an object"),
        ("boolean_id", -32600, "InvalidRequest", "request id"),
        ("float_id", -32600, "InvalidRequest", "request id"),
        ("numeric_method", -32600, "InvalidRequest", "method must be a string"),
        ("numeric_name", -32602, "InvalidParams", "required params.name"),
        ("invalid_calendar_date", -32602, "InvalidParams", "required"),
    ],
)
def test_request_envelope_rejects_malformed_public_inputs(
    mutation: str, code: int, identity: str, message: str
) -> None:
    request = _request("tools_call" if mutation == "numeric_name" else "discover")
    if mutation == "params_list":
        request["params"] = []
    elif mutation == "meta_list":
        request["params"]["_meta"] = []
    elif mutation == "boolean_id":
        request["id"] = True
    elif mutation == "float_id":
        request["id"] = 1.5
    elif mutation == "numeric_method":
        request["method"] = 7
    elif mutation == "numeric_name":
        request["params"]["name"] = 7
    elif mutation == "invalid_calendar_date":
        request["params"]["_meta"][PROTOCOL_VERSION_META] = "2026-02-30"

    error = _raw_error(code, identity, lambda: validate_modern_request(request))
    assert message in str(error)


def test_non_object_request_and_non_string_http_body_name_are_invalid() -> None:
    _raw_error(-32600, "InvalidRequest", lambda: validate_modern_request([]))

    request, headers = request_vector("tools_call")
    request["params"]["name"] = 7
    error = _raw_error(
        -32602,
        "InvalidParams",
        lambda: validate_http_request(request, headers),
    )
    assert "required params.name" in str(error)


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"params": {}},
        {"params": {"_meta": {}}},
        {"params": {"_meta": {CLIENT_CAPABILITIES_META: {"extensions": []}}}},
        {"params": {"_meta": {CLIENT_CAPABILITIES_META: {"extensions": {TASKS_EXTENSION: []}}}}},
        {
            "params": {
                "_meta": {
                    CLIENT_CAPABILITIES_META: {
                        "extensions": {TASKS_EXTENSION: {"mode": "required"}}
                    }
                }
            }
        },
    ],
)
def test_tasks_declaration_rejects_malformed_capability_shapes(payload: dict[str, Any]) -> None:
    _raw_error(-32602, "InvalidParams", lambda: tasks_declared(payload))


def test_duplicate_header_names_and_invalid_transport_media_are_rejected() -> None:
    request, headers = request_vector("discover")
    headers["mcp-method"] = headers["Mcp-Method"]
    _raw_error(-32020, "HeaderMismatch", lambda: validate_http_request(request, headers))

    request, headers = request_vector("discover")
    error = _raw_error(
        -32600,
        "InvalidTransport",
        lambda: validate_http_request(request, headers, response_media_type="application/xml"),
    )
    assert error.http_status == HTTPStatus.NOT_ACCEPTABLE

    error = _raw_error(
        -32600,
        "InvalidTransport",
        lambda: validate_http_request(request, headers, path="/legacy"),
    )
    assert error.http_status == HTTPStatus.METHOD_NOT_ALLOWED


def test_empty_name_uses_unambiguous_base64_sentinel() -> None:
    encoded = encode_mcp_name("")
    assert encoded == "=?base64??="
    assert decode_mcp_name(encoded) == ""


@pytest.mark.parametrize(
    ("versions", "message"),
    [
        (None, "required supportedVersions"),
        ([], "supportedVersions must contain"),
        (["2026-07-28", 7], "supportedVersions must contain"),
        (["2099-01-01"], "frozen protocol version is not advertised"),
    ],
)
def test_discover_result_validates_supported_versions(versions: Any, message: str) -> None:
    result = _discover()
    result["supportedVersions"] = versions
    error = _raw_error(
        -32603,
        "InvalidResult",
        lambda: _classify(result, "server/discover", _request()),
    )
    assert message in str(error)


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("capabilities", [], "required capabilities"),
        ("ttlMs", True, "required ttlMs"),
        ("ttlMs", -1, "ttlMs must be non-negative"),
        ("cacheScope", "shared", "unknown cacheScope"),
    ],
)
def test_cacheable_result_rejects_invalid_cache_fields(
    field: str, value: Any, message: str
) -> None:
    result = _discover()
    result[field] = value
    error = _raw_error(
        -32603,
        "InvalidResult",
        lambda: _classify(result, "server/discover", _request()),
    )
    assert message in str(error)


@pytest.mark.parametrize(
    "content",
    [
        {"type": "text", "text": "hello"},
        {"type": "image", "data": "AA==", "mimeType": "image/png"},
        {"type": "audio", "data": "AA==", "mimeType": "audio/wav"},
        {"type": "resource_link", "name": "example", "uri": "file:///tmp/example"},
        {"type": "resource", "resource": {"uri": "file:///tmp/example", "text": "hello"}},
    ],
)
def test_raw_content_dispatch_accepts_each_known_core_type(content: dict[str, Any]) -> None:
    assert validate_content_block(content) == content["type"]


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ([], "content block must be an object"),
        ({"text": "missing discriminator"}, "required content type"),
        ({"type": "image", "data": "AA=="}, "required mimeType"),
    ],
)
def test_raw_content_dispatch_rejects_missing_shape_and_fields(content: Any, message: str) -> None:
    error = _raw_error(-32603, "InvalidResult", lambda: validate_content_block(content))
    assert message in str(error)


def test_call_tool_result_rejects_non_boolean_error_flag() -> None:
    result = _result("call_complete")
    result["isError"] = 1
    error = _raw_error(-32603, "InvalidResult", lambda: _classify(result))
    assert "isError must be boolean" in str(error)


def test_read_resource_result_has_cache_ttl_not_task_ttl() -> None:
    result = {
        "resultType": "complete",
        "contents": [],
        "ttlMs": 25,
        "cacheScope": "public",
    }
    classified = _classify(result, "resources/read")
    assert classified.shape == "ReadResourceResult"
    assert classified.cache_ttl_ms == result["ttlMs"]
    assert classified.task_ttl_ms is None


def test_complete_result_does_not_fallback_to_an_unimplemented_shape() -> None:
    error = _raw_error(
        -32603,
        "InvalidResult",
        lambda: _classify({"resultType": "complete"}, "tools/list"),
    )
    assert "no raw complete-result validator" in str(error)


def _task_with_status(status: str) -> dict[str, Any]:
    result = _result("get_task")
    result["status"] = status
    return result


def test_cancelled_task_allows_null_ttl_and_omitted_poll_interval() -> None:
    result = _task_with_status("cancelled")
    result["ttlMs"] = None
    del result["pollIntervalMs"]
    classified = _classify(result, "tasks/get", _request("tasks_get"))
    assert classified.shape == "GetTaskResult"
    assert classified.task_ttl_ms is None


@pytest.mark.parametrize("status", ["completed", "failed"])
def test_terminal_task_status_requires_and_accepts_its_result_payload(status: str) -> None:
    result = _task_with_status(status)
    if status == "completed":
        result["result"] = {"content": []}
    else:
        result["error"] = {"code": -32603, "message": "failed"}
    classified = _classify(result, "tasks/get", _request("tasks_get"))
    assert classified.kind == "complete"
    assert classified.task_ttl_ms == result["ttlMs"]


@pytest.mark.parametrize(
    ("status", "field", "value", "message"),
    [
        ("working", "status", None, "unknown task status"),
        ("working", "ttlMs", True, "required ttlMs"),
        ("working", "ttlMs", -1, "ttlMs must be non-negative"),
        ("working", "pollIntervalMs", -1, "pollIntervalMs must be non-negative"),
        ("completed", "result", None, "required result"),
        ("failed", "error", None, "required error"),
    ],
)
def test_task_status_and_timing_fields_fail_closed(
    status: str, field: str, value: Any, message: str
) -> None:
    result = _task_with_status(status)
    result[field] = value
    error = _raw_error(
        -32603,
        "InvalidResult",
        lambda: _classify(result, "tasks/get", _request("tasks_get")),
    )
    assert message in str(error)


def test_task_methods_require_request_and_reject_response_cache_scope() -> None:
    result = _result("get_task")
    _raw_error(-32021, "MissingRequiredClientCapability", lambda: _classify(result, "tasks/get"))

    result["cacheScope"] = "private"
    error = _raw_error(
        -32603,
        "InvalidResult",
        lambda: _classify(result, "tasks/get", _request("tasks_get")),
    )
    assert "not response-cache entries" in str(error)


def test_task_creation_requires_current_request_object() -> None:
    _raw_error(
        -32021,
        "MissingRequiredClientCapability",
        lambda: _classify(_result("create_task"), "tools/call"),
    )


@pytest.mark.parametrize("cache_field", [{"ttlMs": 0}, {"cacheScope": "private"}])
def test_input_required_rejects_any_cache_hint(cache_field: dict[str, Any]) -> None:
    result = {"resultType": "input_required", **cache_field}
    error = _raw_error(-32603, "InvalidResult", lambda: _classify(result))
    assert "must not carry cache hints" in str(error)


def test_input_required_method_and_input_requests_are_validated() -> None:
    _raw_error(
        -32603,
        "InvalidResult",
        lambda: _classify({"resultType": "input_required"}, "server/discover"),
    )

    result = {"resultType": "input_required", "inputRequests": {}}
    classified = _classify(result)
    assert classified.kind == "input_required"
    assert classified.cache_ttl_ms is None

    result["inputRequests"] = []
    _raw_error(-32603, "InvalidResult", lambda: _classify(result))


def test_raw_result_requires_an_object_and_string_result_type() -> None:
    _raw_error(-32603, "InvalidResult", lambda: _classify([]))
    error = _raw_error(-32603, "InvalidResult", lambda: _classify({"resultType": 7}))
    assert "required resultType" in str(error)


def test_typed_content_block_returns_validated_core_model() -> None:
    content = parse_typed_content_block({"type": "text", "text": "hello"})
    assert isinstance(content, core.TextContent)
    assert content.text == "hello"

    with pytest.raises(ValueError, match="unknown content type"):
        parse_typed_content_block([])


@pytest.mark.parametrize("value", [{}, [], {"resultType": 7}])
def test_typed_result_requires_discriminator(value: Any) -> None:
    with pytest.raises(ValueError, match="required resultType|unknown resultType"):
        classify_typed_result(value)


def test_typed_input_required_returns_input_required_model() -> None:
    result = classify_typed_result(
        {"resultType": "input_required", "requestState": "opaque", "inputRequests": {}}
    )
    assert isinstance(result, core.InputRequiredResult)
    assert result.result_type == "input_required"
    assert result.request_state == "opaque"
    assert result.input_requests == {}


def test_typed_task_returns_create_task_model_with_lifecycle_fields() -> None:
    value = deepcopy(_result("create_task"))
    result = classify_typed_result(value)
    assert isinstance(result, tasks.CreateTaskResult)
    assert result.result_type == "task"
    assert result.task_id == "task-123"
    assert result.ttl_ms == value["ttlMs"]
