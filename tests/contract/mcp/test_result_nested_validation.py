from __future__ import annotations

from typing import Any

import pytest
from pydantic import TypeAdapter
from raw_vectors import request_vector, result_vector

from ars.domains.mcp.protocol import core, tasks
from ars.domains.mcp.protocol.raw_headers import RawProtocolError
from ars.domains.mcp.protocol.raw_results import classify_result as classify_raw_result
from ars.domains.mcp.protocol.typed import classify_result as classify_typed_result

INVALID_RESULT_CODE = -32603


def _read_resource(contents: list[Any]) -> dict[str, Any]:
    return {
        "resultType": "complete",
        "contents": contents,
        "ttlMs": 0,
        "cacheScope": "private",
    }


def _assert_raw_and_typed_result(value: dict[str, Any], method: str) -> None:
    request_name = "discover" if method == "server/discover" else "tools_call"
    request = request_vector(request_name)[0]
    classify_raw_result(value, method=method, request=request)
    classify_typed_result(value)


def _assert_raw_and_typed_reject(value: dict[str, Any], method: str) -> None:
    request_name = "discover" if method == "server/discover" else "tools_call"
    request = request_vector(request_name)[0]
    with pytest.raises(RawProtocolError) as caught:
        classify_raw_result(value, method=method, request=request)
    assert caught.value.code == INVALID_RESULT_CODE
    assert caught.value.identity == "InvalidResult"
    with pytest.raises(ValueError):
        classify_typed_result(value)


@pytest.mark.parametrize(
    "contents",
    [
        {"uri": "file:///tmp/file", "mimeType": "text/plain", "text": "hello", "_meta": {}},
        {"uri": "file:///tmp/file", "mimeType": "image/png", "blob": "AA==", "_meta": {}},
    ],
)
def test_read_resource_accepts_text_and_blob_contents(contents: dict[str, Any]) -> None:
    value = _read_resource([contents])
    raw = classify_raw_result(value, method="resources/read")
    typed = classify_typed_result(value)

    assert raw.shape == "ReadResourceResult"
    assert isinstance(typed, core.ReadResourceResult)
    assert typed.contents[0].uri == contents["uri"]


@pytest.mark.parametrize(
    "contents",
    [
        42,
        {"uri": "file:///tmp/file"},
        {"uri": "file:///tmp/file", "text": "hello", "blob": "AA=="},
        {"uri": "file:///tmp/file", "text": 7},
        {"uri": "file:///tmp/file", "blob": 7},
        {"uri": "file:///tmp/file", "text": "hello", "mimeType": 7},
        {"uri": "file:///tmp/file", "text": "hello", "_meta": []},
    ],
)
def test_read_resource_rejects_invalid_contents_union(contents: Any) -> None:
    _assert_raw_and_typed_reject(_read_resource([contents]), "resources/read")


@pytest.mark.parametrize(
    "structured",
    [
        "text",
        42,
        1.5,
        True,
        None,
        ["one", 2, None],
        {"nested": {"values": [1, None, False]}},
    ],
)
def test_structured_content_accepts_every_json_value_category(structured: Any) -> None:
    value = result_vector("call_complete")["value"]
    value["structuredContent"] = structured
    _assert_raw_and_typed_result(value, "tools/call")


@pytest.mark.parametrize(
    "structured",
    [{"not-json"}, {"bad": object()}, float("nan"), {1: "non-string-key"}],
)
def test_structured_content_rejects_non_json_python_values(structured: Any) -> None:
    value = result_vector("call_complete")["value"]
    value["structuredContent"] = structured
    _assert_raw_and_typed_reject(value, "tools/call")


def _discover_with_capabilities(capabilities: Any) -> dict[str, Any]:
    result = result_vector("discover_complete")["value"]
    result["capabilities"] = capabilities
    return result


def test_discover_accepts_all_seven_capability_members() -> None:
    capabilities = {
        "completions": {},
        "experimental": {"com.example.vendor/experimental": {}},
        "extensions": {
            "io.modelcontextprotocol/tasks": {},
            "com.example.vendor/extension": {"enabled": True},
        },
        "logging": {},
        "prompts": {"listChanged": True},
        "resources": {"listChanged": False, "subscribe": True},
        "tools": {"listChanged": True},
    }
    result = _discover_with_capabilities(capabilities)
    _assert_raw_and_typed_result(result, "server/discover")


@pytest.mark.parametrize(
    "capabilities",
    [
        [],
        {"tools": []},
        {"tools": {"listChanged": 1}},
        {"prompts": {"listChanged": "yes"}},
        {"resources": {"subscribe": 1}},
        {"extensions": []},
        {"extensions": {"bad": {}}},
        {"extensions": {"com.example.vendor/": {}}},
        {"extensions": {"io.modelcontextprotocol/tasks": []}},
        {"experimental": {"bad": []}},
        {"completions": []},
        {"logging": []},
        {"subscriptions": {}},
    ],
)
def test_discover_rejects_malformed_capabilities(capabilities: Any) -> None:
    _assert_raw_and_typed_reject(_discover_with_capabilities(capabilities), "server/discover")


def test_discover_capabilities_extensions_is_optional() -> None:
    _assert_raw_and_typed_result(_discover_with_capabilities({"tools": {}}), "server/discover")


def test_discover_instructions_must_be_a_string() -> None:
    result = result_vector("discover_complete")["value"]
    result["instructions"] = 7
    _assert_raw_and_typed_reject(result, "server/discover")


def test_failed_task_rejects_unknown_error_fields_and_non_json_data() -> None:
    for error in (
        {"code": -32603, "message": "failed", "vendorNote": True},
        {"code": -32603, "message": "failed", "data": {"bad": object()}},
    ):
        result = result_vector("get_task")["value"]
        result["status"] = "failed"
        result["error"] = error
        request = request_vector("tasks_get")[0]
        with pytest.raises(RawProtocolError):
            classify_raw_result(result, method="tasks/get", request=request)
        with pytest.raises(ValueError):
            TypeAdapter(tasks.GetTaskResult).validate_python(result)


def test_completed_task_result_requires_json_compatible_mapping_values() -> None:
    result = result_vector("get_task")["value"]
    result["status"] = "completed"
    result["result"] = {"bad": object()}
    request = request_vector("tasks_get")[0]

    with pytest.raises(RawProtocolError):
        classify_raw_result(result, method="tasks/get", request=request)
    with pytest.raises(ValueError):
        TypeAdapter(tasks.GetTaskResult).validate_python(result)
