from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from pydantic import TypeAdapter
from raw_vectors import regression_vector, request_vector, result_vector

from ars.domains.mcp import protocol
from ars.domains.mcp.protocol import core, tasks
from ars.domains.mcp.protocol.raw_headers import (
    CLIENT_CAPABILITIES_META,
    RawProtocolError,
    validate_http_request,
    validate_modern_request,
)
from ars.domains.mcp.protocol.raw_results import classify_result as classify_raw_result
from ars.domains.mcp.protocol.raw_results import validate_content_block
from ars.domains.mcp.protocol.typed import classify_result as classify_typed_result
from ars.domains.mcp.protocol.typed import parse_content_block as parse_typed_content_block

ROOT = Path(__file__).resolve().parents[3]
SAFE_INT_MAX = 9007199254740991
INVALID_RESULT_CODE = -32603
INVALID_PARAMS_CODE = -32602
TASK_STATUSES = ["working", "input_required", "completed", "failed", "cancelled"]


def _raw_error(operation: Any) -> RawProtocolError:
    with pytest.raises(RawProtocolError) as caught:
        operation()
    assert caught.value.code == INVALID_RESULT_CODE
    assert caught.value.identity == "InvalidResult"
    return caught.value


def _task(status: str, *, creation: bool = False) -> dict[str, Any]:
    result = result_vector("create_task" if creation else "get_task")["value"]
    result["status"] = status
    if creation:
        return result
    if status == "input_required":
        result["inputRequests"] = regression_vector("mrtr", "official")
    elif status == "completed":
        result["result"] = {"content": []}
    elif status == "failed":
        result["error"] = {"code": -32603, "message": "failed"}
    return result


def _classify_task(result: dict[str, Any], *, creation: bool = False) -> Any:
    method = "tools/call" if creation else "tasks/get"
    request_name = "tools_call_tasks" if creation else "tasks_get"
    request = request_vector(request_name)[0]
    return classify_raw_result(result, method=method, request=request)


@pytest.mark.parametrize("status", TASK_STATUSES)
def test_every_task_status_has_a_valid_discriminated_shape(status: str) -> None:
    query = _task(status)
    assert _classify_task(query).shape == "GetTaskResult"
    assert TypeAdapter(tasks.GetTaskResult).validate_python(query).status == status

    created = _task(status, creation=True)
    assert _classify_task(created, creation=True).shape == "CreateTaskResult"
    typed_created = classify_typed_result(created)
    assert isinstance(typed_created, tasks.CreateTaskResult)
    assert typed_created.status == status


@pytest.mark.parametrize("status", TASK_STATUSES)
def test_every_task_status_enforces_safe_ttl_boundaries(status: str) -> None:
    for ttl in (0, SAFE_INT_MAX, None):
        value = _task(status)
        value["ttlMs"] = ttl
        assert _classify_task(value).task_ttl_ms == ttl

    value = _task(status)
    value["ttlMs"] = SAFE_INT_MAX + 1
    with pytest.raises(RawProtocolError, match="safe integer"):
        _classify_task(value)


@pytest.mark.parametrize("field", ["ttlMs", "pollIntervalMs"])
@pytest.mark.parametrize("value", [-1, SAFE_INT_MAX + 1, True, "1"])
def test_task_timing_rejects_negative_out_of_range_and_wrong_types(field: str, value: Any) -> None:
    result = _task("working")
    result[field] = value
    with pytest.raises(RawProtocolError):
        _classify_task(result)


def test_task_poll_interval_accepts_safe_upper_boundary() -> None:
    result = _task("working")
    result["pollIntervalMs"] = SAFE_INT_MAX
    assert _classify_task(result).kind == "complete"


def test_input_required_task_requires_input_requests() -> None:
    result = _task("input_required")
    del result["inputRequests"]
    error = _raw_error(lambda: _classify_task(result))
    assert "required inputRequests" in str(error)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("inputRequests", {}),
        ("result", {}),
        ("error", {"code": -32603, "message": "failed"}),
    ],
)
def test_create_task_rejects_detailed_task_fields(field: str, value: Any) -> None:
    result = _task("input_required", creation=True)
    result[field] = value
    _raw_error(lambda: _classify_task(result, creation=True))
    with pytest.raises(ValueError):
        classify_typed_result(result)


@pytest.mark.parametrize("field", ["code", "message"])
def test_failed_task_requires_complete_jsonrpc_error(field: str) -> None:
    result = _task("failed")
    del result["error"][field]
    with pytest.raises(RawProtocolError, match=f"required {field}"):
        _classify_task(result)


def test_task_status_message_must_be_a_string() -> None:
    result = _task("working")
    result["statusMessage"] = 7
    with pytest.raises(RawProtocolError, match="required statusMessage"):
        _classify_task(result)


@pytest.mark.parametrize("name", ["official", "sampling_tools"])
def test_raw_and_typed_mrtr_accept_the_same_complete_input_requests(name: str) -> None:
    requests = regression_vector("mrtr", name)
    value = {"resultType": "input_required", "inputRequests": requests}

    raw = classify_raw_result(value, method="tools/call")
    typed = classify_typed_result(value)

    assert raw.kind == "input_required"
    assert isinstance(typed, core.InputRequiredResult)
    assert typed.input_requests.keys() == requests.keys()


def test_raw_and_typed_mrtr_reject_bare_input_required() -> None:
    value = {"resultType": "input_required"}
    _raw_error(lambda: classify_raw_result(value, method="tools/call"))
    with pytest.raises(ValueError, match="inputRequests or requestState"):
        classify_typed_result(value)


def test_raw_and_typed_mrtr_reject_list_input_requests() -> None:
    value = {"resultType": "input_required", "inputRequests": []}
    _raw_error(lambda: classify_raw_result(value, method="tools/call"))
    with pytest.raises(ValueError):
        classify_typed_result(value)


def test_raw_and_typed_mrtr_reject_future_method() -> None:
    value = {
        "resultType": "input_required",
        "inputRequests": regression_vector("mrtr", "future_method"),
    }
    _raw_error(lambda: classify_raw_result(value, method="tools/call"))
    with pytest.raises(ValueError):
        classify_typed_result(value)


@pytest.mark.parametrize(
    "payload",
    [
        {"method": "elicitation/create", "params": {"message": 7, "requestedSchema": {}}},
        {
            "method": "elicitation/create",
            "params": {"message": "hello", "mode": "future"},
        },
        {
            "method": "elicitation/create",
            "params": {
                "message": "hello",
                "requestedSchema": {"type": "object", "properties": []},
            },
        },
        {"method": "roots/list", "params": []},
        {
            "method": "sampling/createMessage",
            "params": {"messages": [], "maxTokens": True},
        },
        {
            "method": "sampling/createMessage",
            "params": {
                "messages": [{"role": "future", "content": {"type": "text", "text": "x"}}],
                "maxTokens": 10,
            },
        },
        {
            "method": "sampling/createMessage",
            "params": {
                "messages": [{"role": "user", "content": {"type": "text", "text": 7}}],
                "maxTokens": 10,
            },
        },
        {
            "method": "elicitation/create",
            "params": {
                "message": "hello",
                "requestedSchema": {"type": "array", "properties": {}},
            },
        },
        {
            "method": "elicitation/create",
            "params": {
                "message": "hello",
                "requestedSchema": {
                    "type": "object",
                    "properties": {"nested": {"type": "object"}},
                },
            },
        },
        {
            "method": "elicitation/create",
            "params": {
                "message": "hello",
                "requestedSchema": {
                    "type": "object",
                    "properties": {"name": {"type": "string"}},
                    "required": [7],
                },
            },
        },
        {
            "method": "sampling/createMessage",
            "params": {"messages": [], "maxTokens": 10, "includeContext": "future"},
        },
        {
            "method": "sampling/createMessage",
            "params": {"messages": [], "maxTokens": 10, "temperature": "hot"},
        },
        {
            "method": "sampling/createMessage",
            "params": {"messages": [], "maxTokens": 10, "stopSequences": [7]},
        },
    ],
)
def test_raw_and_typed_mrtr_reject_malformed_nested_params(payload: dict[str, Any]) -> None:
    value = {"resultType": "input_required", "inputRequests": {"bad": payload}}
    _raw_error(lambda: classify_raw_result(value, method="tools/call"))
    with pytest.raises(ValueError):
        classify_typed_result(value)


def test_mrtr_accepts_roots_meta_and_form_without_required_list() -> None:
    requests = {
        "form": {
            "method": "elicitation/create",
            "params": {
                "message": "hello",
                "requestedSchema": {"type": "object", "properties": {}},
            },
        },
        "roots": {"method": "roots/list", "params": {"_meta": {}}},
    }
    value = {"resultType": "input_required", "inputRequests": requests}
    assert classify_raw_result(value, method="tools/call").kind == "input_required"
    assert isinstance(classify_typed_result(value), core.InputRequiredResult)


def test_tool_result_omits_optional_is_error() -> None:
    requests = regression_vector("mrtr", "sampling_tools")
    tool_result = requests["tool_exchange"]["params"]["messages"][1]["content"]
    del tool_result["isError"]
    value = {"resultType": "input_required", "inputRequests": requests}
    assert classify_raw_result(value, method="tools/call").kind == "input_required"
    assert isinstance(classify_typed_result(value), core.InputRequiredResult)


def test_input_request_keys_must_be_strings() -> None:
    root_request = regression_vector("mrtr", "official")["roots"]
    value = {"resultType": "input_required", "inputRequests": {1: root_request}}
    error = _raw_error(lambda: classify_raw_result(value, method="tools/call"))
    assert "keys must be strings" in str(error)
    with pytest.raises(ValueError):
        classify_typed_result(value)


def test_discover_cache_ttl_has_no_tasks_safe_integer_ceiling() -> None:
    result = result_vector("discover_complete")["value"]
    result["ttlMs"] = SAFE_INT_MAX + 1
    request = request_vector("discover")[0]
    raw = classify_raw_result(result, method="server/discover", request=request)
    typed = classify_typed_result(result)
    assert raw.cache_ttl_ms == SAFE_INT_MAX + 1
    assert isinstance(typed, core.DiscoverResult)
    assert typed.ttl_ms == SAFE_INT_MAX + 1


def test_elicitation_accepts_all_primitive_schema_branches() -> None:
    properties = {
        "text": {
            "type": "string",
            "minLength": 1,
            "maxLength": 50,
            "format": "email",
            "default": "user@example.com",
        },
        "count": {"type": "integer", "minimum": 0, "maximum": 10, "default": 1},
        "plainNumber": {"type": "number"},
        "flag": {"type": "boolean", "default": False},
        "single": {"type": "string", "enum": ["one", "two"], "default": "one"},
        "legacy": {"type": "string", "enum": ["one"], "enumNames": ["One"]},
        "titled": {
            "type": "string",
            "oneOf": [{"const": "one", "title": "One"}],
            "default": "one",
        },
        "multi": {
            "type": "array",
            "items": {"type": "string", "enum": ["one", "two"]},
            "minItems": 0,
            "maxItems": 2,
            "default": ["one"],
        },
        "titledMulti": {
            "type": "array",
            "items": {"anyOf": [{"const": "one", "title": "One"}]},
            "default": ["one"],
        },
        "multiWithoutDefault": {
            "type": "array",
            "items": {"type": "string", "enum": ["one", "two"]},
        },
    }
    request = {
        "method": "elicitation/create",
        "params": {
            "message": "Complete the form",
            "requestedSchema": {
                "type": "object",
                "properties": properties,
                "required": ["text"],
            },
        },
    }
    value = {"resultType": "input_required", "inputRequests": {"form": request}}
    assert classify_raw_result(value, method="tools/call").kind == "input_required"
    assert isinstance(classify_typed_result(value), core.InputRequiredResult)


def test_sampling_accepts_complete_tool_and_model_preferences() -> None:
    request = {
        "method": "sampling/createMessage",
        "params": {
            "messages": [],
            "maxTokens": 100,
            "tools": [
                {
                    "name": "search",
                    "title": "Search",
                    "description": "Search resources",
                    "inputSchema": {"type": "object", "properties": {}},
                    "outputSchema": {"type": "object"},
                    "annotations": {
                        "title": "Safe search",
                        "readOnlyHint": True,
                        "destructiveHint": False,
                        "idempotentHint": True,
                        "openWorldHint": False,
                    },
                    "icons": [{"src": "https://example.com/icon.png"}],
                    "_meta": {},
                },
                {"name": "minimal", "inputSchema": {"type": "object"}},
            ],
            "toolChoice": {"mode": "auto"},
            "modelPreferences": {
                "hints": [{"name": "example-model"}],
                "costPriority": 0,
                "speedPriority": 0.5,
                "intelligencePriority": 1,
            },
        },
    }
    value = {"resultType": "input_required", "inputRequests": {"sampling": request}}
    assert classify_raw_result(value, method="tools/call").kind == "input_required"
    assert isinstance(classify_typed_result(value), core.InputRequiredResult)


@pytest.mark.parametrize(
    "payload",
    [
        {
            "method": "elicitation/create",
            "params": {
                "message": "hello",
                "requestedSchema": {
                    "type": "object",
                    "properties": {"choice": {"type": "string", "enum": 7}},
                },
            },
        },
        {
            "method": "elicitation/create",
            "params": {
                "message": "hello",
                "requestedSchema": {
                    "type": "object",
                    "properties": {"count": {"type": "integer", "minimum": "0"}},
                },
            },
        },
        {
            "method": "elicitation/create",
            "params": {
                "message": "hello",
                "requestedSchema": {
                    "type": "object",
                    "properties": {"flag": {"type": "boolean", "default": 1}},
                },
            },
        },
        {
            "method": "elicitation/create",
            "params": {
                "message": "hello",
                "requestedSchema": {
                    "type": "object",
                    "properties": {"multi": {"type": "array", "items": 7}},
                },
            },
        },
        {
            "method": "sampling/createMessage",
            "params": {"messages": [], "maxTokens": 1, "tools": [7]},
        },
        {
            "method": "sampling/createMessage",
            "params": {
                "messages": [],
                "maxTokens": 1,
                "tools": [{"name": "bad", "inputSchema": {"type": "string"}}],
            },
        },
        {
            "method": "sampling/createMessage",
            "params": {
                "messages": [],
                "maxTokens": 1,
                "modelPreferences": {"hints": [7]},
            },
        },
        {
            "method": "sampling/createMessage",
            "params": {
                "messages": [],
                "maxTokens": 1,
                "modelPreferences": {"costPriority": 2},
            },
        },
        {
            "method": "sampling/createMessage",
            "params": {"messages": [], "maxTokens": 1, "toolChoice": {"mode": "future"}},
        },
        {
            "method": "elicitation/create",
            "params": {
                "message": "hello",
                "requestedSchema": {
                    "type": "object",
                    "properties": {"text": {"type": "string", "format": "future"}},
                },
            },
        },
        {
            "method": "elicitation/create",
            "params": {
                "message": "hello",
                "requestedSchema": {
                    "type": "object",
                    "properties": {"choice": {"type": "string", "oneOf": 7}},
                },
            },
        },
        {
            "method": "elicitation/create",
            "params": {
                "message": "hello",
                "requestedSchema": {
                    "type": "object",
                    "properties": {
                        "multi": {"type": "array", "items": {"type": "number", "enum": []}}
                    },
                },
            },
        },
    ],
)
def test_raw_and_typed_reject_deeply_malformed_nested_params(payload: dict[str, Any]) -> None:
    value = {"resultType": "input_required", "inputRequests": {"bad": payload}}
    _raw_error(lambda: classify_raw_result(value, method="tools/call"))
    with pytest.raises(ValueError):
        classify_typed_result(value)


@pytest.mark.parametrize("field", ["tools", "hints"])
@pytest.mark.parametrize("container", [7, None])
def test_raw_and_typed_reject_non_array_tools_and_hints(field: str, container: Any) -> None:
    params = {"messages": [], "maxTokens": 1}
    if field == "tools":
        params["tools"] = container
    else:
        params["modelPreferences"] = {"hints": container}
    value = {
        "resultType": "input_required",
        "inputRequests": {"bad": {"method": "sampling/createMessage", "params": params}},
    }
    error = _raw_error(lambda: classify_raw_result(value, method="tools/call"))
    assert f"{field} must be an array" in str(error)
    with pytest.raises(ValueError):
        classify_typed_result(value)


@pytest.mark.parametrize("priority", [0, 0.5, 1])
def test_annotations_accept_priority_in_closed_unit_interval(priority: float) -> None:
    content = {
        "type": "text",
        "text": "hello",
        "annotations": {
            "audience": ["user", "assistant"],
            "priority": priority,
            "lastModified": "2026-07-28T00:00:00Z",
        },
    }
    assert validate_content_block(content) == "text"
    assert parse_typed_content_block(content).annotations.priority == priority


@pytest.mark.parametrize(
    "annotations",
    [
        {"priority": 2},
        {"priority": True},
        {"audience": ["future"]},
        {"lastModified": 7},
    ],
)
def test_raw_and_typed_reject_malformed_annotations(annotations: dict[str, Any]) -> None:
    content = {"type": "text", "text": "hello", "annotations": annotations}
    _raw_error(lambda: validate_content_block(content))
    with pytest.raises(ValueError):
        parse_typed_content_block(content)


def test_resource_size_is_an_integer_without_extra_raw_minimum() -> None:
    content = {
        "type": "resource_link",
        "name": "file",
        "uri": "file:///tmp/file",
        "size": -1,
    }
    assert validate_content_block(content) == "resource_link"
    assert parse_typed_content_block(content).size == -1

    content["size"] = 1.5
    _raw_error(lambda: validate_content_block(content))
    with pytest.raises(ValueError):
        parse_typed_content_block(content)


def test_raw_and_typed_reject_empty_reverse_domain_extension_name() -> None:
    result = result_vector("call_complete")["value"]
    result["com.example.vendor/"] = {"must": "fail"}
    request = request_vector("tools_call")[0]
    _raw_error(lambda: classify_raw_result(result, method="tools/call", request=request))
    with pytest.raises(ValueError):
        classify_typed_result(result)


@pytest.mark.parametrize(
    "content",
    [
        {
            "type": "resource_link",
            "name": "file",
            "uri": "file:///tmp/file",
            "title": "File",
            "description": "Example",
            "mimeType": "text/plain",
            "size": 0,
            "icons": [
                {
                    "src": "https://example.com/icon.png",
                    "mimeType": "image/png",
                    "sizes": ["48x48"],
                    "theme": "dark",
                }
            ],
            "annotations": {},
            "_meta": {},
        },
        {
            "type": "resource",
            "resource": {"uri": "file:///tmp/file", "blob": "AA==", "_meta": {}},
            "annotations": {},
            "_meta": {},
        },
        {
            "type": "resource_link",
            "name": "file",
            "uri": "file:///tmp/file",
            "icons": [{"src": "https://example.com/icon.png"}],
        },
    ],
)
def test_raw_and_typed_content_accept_nested_resource_shapes(content: dict[str, Any]) -> None:
    assert validate_content_block(content) == content["type"]
    assert parse_typed_content_block(content).type == content["type"]


@pytest.mark.parametrize(
    "name",
    [
        "text_wrong_scalar",
        "image_wrong_data",
        "audio_wrong_mime",
        "resource_link_wrong_uri",
        "resource_link_missing_name",
        "resource_link_bad_icon",
        "resource_link_icons_not_list",
        "resource_link_bad_sizes",
        "resource_link_bad_theme",
        "embedded_resource_list",
        "embedded_text_wrong",
        "embedded_blob_wrong",
        "embedded_missing_payload",
        "embedded_both_payloads",
        "annotations_wrong",
        "unknown_core_field",
    ],
)
def test_raw_and_typed_content_reject_the_same_malformed_golden(name: str) -> None:
    content = regression_vector("content", name)
    _raw_error(lambda: validate_content_block(content))
    with pytest.raises(ValueError):
        parse_typed_content_block(content)


def test_raw_and_typed_complete_result_reject_partial_call_tool() -> None:
    value = regression_vector("complete", "partial_call_tool")
    _raw_error(lambda: classify_raw_result(value, method="tools/call"))
    with pytest.raises(ValueError):
        classify_typed_result(value)


@pytest.mark.parametrize(
    ("name", "value", "model"),
    [
        (
            "untitled_single",
            {"type": "string", "enum": ["one", "two"]},
            core.UntitledSingleSelectEnumSchema,
        ),
        (
            "titled_single",
            {"type": "string", "oneOf": [{"const": "one", "title": "One"}]},
            core.TitledSingleSelectEnumSchema,
        ),
        (
            "untitled_multi",
            {"type": "array", "items": {"type": "string", "enum": ["one", "two"]}},
            core.UntitledMultiSelectEnumSchema,
        ),
        (
            "titled_multi",
            {
                "type": "array",
                "items": {"anyOf": [{"const": "one", "title": "One"}]},
            },
            core.TitledMultiSelectEnumSchema,
        ),
    ],
)
def test_enum_schema_accepts_every_titled_and_selection_branch(
    name: str, value: dict[str, Any], model: type
) -> None:
    parsed = TypeAdapter(core.EnumSchema).validate_python(value)
    assert isinstance(parsed, model), name
    assert parsed.model_dump(mode="json", by_alias=True, exclude_none=True) == value


def test_typed_generic_result_rejects_vendor_note_and_preserves_reverse_domain_json() -> None:
    with pytest.raises(ValueError, match="invalid result extension key"):
        core.Result.model_validate({"resultType": "complete", "vendorNote": True})

    extension = {"values": [1, None, True], "nested": {"score": 1.5}}
    result = core.Result.model_validate(
        {"resultType": "complete", "com.example.vendor/note": extension}
    )
    dumped = result.model_dump(mode="json", by_alias=True, exclude_none=True)
    assert dumped["com.example.vendor/note"] == extension


def test_raw_imports_and_harness_have_no_generated_or_pydantic_runtime_dependency() -> None:
    script = r"""
import sys

def assert_clean():
    assert not any(name == "pydantic" or name.startswith("pydantic.") for name in sys.modules)
    assert not any(name.startswith("ars.domains.mcp.protocol.generated") for name in sys.modules)

from ars.domains.mcp.protocol._naming import is_free_form_extension_key
from ars.domains.mcp.protocol.raw_accept import parse_accept
from ars.domains.mcp.protocol.raw_capabilities import validate_client_capabilities
from ars.domains.mcp.protocol.raw_headers import validate_http_request
from ars.domains.mcp.protocol.raw_results import classify_result
from raw_vectors import request_vector, result_vector

assert_clean()
assert is_free_form_extension_key("com.example.vendor/trace")
assert parse_accept("application/json, text/event-stream") == {
    "application/json": 1.0,
    "text/event-stream": 1.0,
}
validate_client_capabilities({"extensions": {"io.modelcontextprotocol/tasks": {}}})
assert_clean()
request, headers = request_vector("discover")
validate_http_request(request, headers)
vector = result_vector("discover_complete")
classify_result(vector["value"], method=vector["method"], request=request)
assert_clean()
print("raw imports and harness are independent")
"""
    environment = os.environ.copy()
    environment["PYTHONPATH"] = os.pathsep.join(
        [str(ROOT / "src"), str(Path(__file__).resolve().parent)]
    )
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "raw imports and harness are independent" in result.stdout


def test_lazy_protocol_package_rejects_unknown_export() -> None:
    with pytest.raises(AttributeError, match="not_an_export"):
        _ = protocol.not_an_export


@pytest.mark.parametrize(
    ("capabilities", "accepted"),
    [
        (
            {
                "extensions": {
                    "io.modelcontextprotocol/tasks": {},
                    "io.modelcontextprotocol/oauth-client-credentials": {},
                    "com.example.vendor/extension": {"enabled": True},
                }
            },
            True,
        ),
        ({"extensions": {"bad": {}}}, False),
        ({"extensions": {"io.modelcontextprotocol/tasks": []}}, False),
        ({"experimental": []}, False),
    ],
)
def test_client_capability_json_and_http_validation_agree(
    capabilities: dict[str, Any], accepted: bool
) -> None:
    def request_pair() -> tuple[dict[str, Any], dict[str, str]]:
        request, headers = request_vector("discover")
        request["params"]["_meta"][CLIENT_CAPABILITIES_META] = capabilities
        return request, headers

    if accepted:
        request, headers = request_pair()
        validate_modern_request(request)
        validate_http_request(request, headers)
        return

    with pytest.raises(RawProtocolError) as json_error:
        validate_modern_request(request_pair()[0])
    with pytest.raises(RawProtocolError) as http_error:
        validate_http_request(*request_pair())
    assert json_error.value.code == http_error.value.code == INVALID_PARAMS_CODE
