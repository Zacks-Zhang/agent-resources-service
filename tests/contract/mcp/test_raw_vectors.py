from __future__ import annotations

import ast
import os
import sys
from collections.abc import Generator
from contextlib import contextmanager
from copy import deepcopy
from http import HTTPStatus
from pathlib import Path

import pytest
from raw_vectors import header_vectors, request_vector, result_vector

from ars.domains.mcp.protocol.raw_headers import (
    HEADER_MISMATCH,
    MISSING_REQUIRED_CLIENT_CAPABILITY,
    PROTOCOL_VERSION_META,
    RawProtocolError,
    decode_mcp_name,
    encode_mcp_name,
    missing_tasks_capability_error,
    parse_raw_json,
    validate_http_request,
    validate_modern_request,
)
from ars.domains.mcp.protocol.raw_results import classify_result

ROOT = Path(__file__).resolve().parents[3]
STANDARD_ACCEPT = "application/json, text/event-stream"
VALID_REQUESTS = (
    "discover",
    "tools_call",
    "tools_call_tasks",
    "resources_read_tasks",
    "tasks_get",
    "tasks_update",
    "tasks_cancel",
)
VALID_RESULTS = (
    "discover_complete",
    "call_complete",
    "input_required",
    "create_task",
    "get_task",
    "update_task",
    "cancel_task",
)


@contextmanager
def _error(
    code: int, identity: str
) -> Generator[pytest.ExceptionInfo[RawProtocolError], None, None]:
    with pytest.raises(RawProtocolError) as caught:
        yield caught
    assert caught.value.code == code
    assert caught.value.identity == identity


def test_raw_modules_and_vector_loader_cannot_depend_on_generated_types_or_network() -> None:
    paths = [
        ROOT / "src/ars/domains/mcp/protocol/raw_headers.py",
        ROOT / "src/ars/domains/mcp/protocol/raw_results.py",
        ROOT / "src/ars/domains/mcp/protocol/raw_content.py",
        ROOT / "src/ars/domains/mcp/protocol/raw_input.py",
        ROOT / "src/ars/domains/mcp/protocol/raw_accept.py",
        ROOT / "src/ars/domains/mcp/protocol/raw_capabilities.py",
        ROOT / "src/ars/domains/mcp/protocol/_naming.py",
        Path(__file__).with_name("raw_vectors.py"),
    ]
    for path in paths:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                roots = {alias.name.partition(".")[0] for alias in node.names}
                assert roots <= sys.stdlib_module_names, (path, roots)
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    allowed = {
                        "raw_results.py": {
                            "_naming",
                            "raw_accept",
                            "raw_capabilities",
                            "raw_headers",
                            "raw_content",
                            "raw_input",
                        },
                        "raw_headers.py": {"raw_accept", "raw_capabilities"},
                        "raw_content.py": {"_naming", "raw_headers"},
                        "raw_input.py": {"raw_content"},
                        "raw_capabilities.py": {"_naming"},
                    }
                    assert node.module in allowed.get(path.name, set())
                else:
                    if (
                        "MUTANT_UNDER_TEST" in os.environ
                        and node.module == "mutmut.mutation.trampoline"
                    ):
                        continue
                    assert (node.module or "").partition(".")[0] in sys.stdlib_module_names


@pytest.mark.parametrize("name", VALID_REQUESTS)
def test_valid_raw_requests_and_http_bindings(name: str) -> None:
    request, headers = request_vector(name)

    assert validate_modern_request(deepcopy(request)) == request
    binding = validate_http_request(request, headers)

    assert binding.method == request["method"]
    assert binding.protocol_version == "2026-07-28"
    assert binding.path == "/mcp"


@pytest.mark.parametrize(
    "vector", header_vectors("accept_valid"), ids=lambda vector: vector["name"]
)
def test_accept_golden_vectors_bind_successfully(vector: dict[str, str]) -> None:
    request, headers = request_vector("discover")

    binding = validate_http_request(request, headers | {"Accept": vector["value"]})

    assert binding.method == "server/discover"
    assert binding.path == "/mcp"


@pytest.mark.parametrize(
    "vector", header_vectors("accept_invalid"), ids=lambda vector: vector["name"]
)
def test_accept_golden_vectors_fail_closed(vector: dict[str, str | None]) -> None:
    request, headers = request_vector("discover")
    if vector["value"] is None:
        headers.pop("Accept")
    else:
        headers["Accept"] = vector["value"]

    with _error(HEADER_MISMATCH, "HeaderMismatch") as caught:
        validate_http_request(request, headers)

    assert caught.value.http_status == HTTPStatus.BAD_REQUEST


def test_single_post_supports_sse_and_rejects_legacy_transport() -> None:
    request, headers = request_vector("discover")
    binding = validate_http_request(request, headers, response_media_type="text/event-stream")
    assert binding.response_media_type == "text/event-stream"

    with _error(-32600, "InvalidTransport") as caught:
        validate_http_request(request, headers, http_method="GET")
    assert caught.value.http_status == HTTPStatus.METHOD_NOT_ALLOWED
    with _error(-32600, "InvalidTransport"):
        validate_http_request(request, headers | {"Last-Event-ID": "event-1"})


def test_unsupported_version_uses_official_error_data_fields() -> None:
    request, headers = request_vector("discover")
    request["params"]["_meta"][PROTOCOL_VERSION_META] = "2099-01-01"
    headers["MCP-Protocol-Version"] = "2099-01-01"

    with _error(-32022, "UnsupportedProtocolVersionError") as caught:
        validate_http_request(request, headers)

    assert caught.value.data == {"supported": ["2026-07-28"], "requested": "2099-01-01"}


@pytest.mark.parametrize(
    "name", ["missing_protocol_version_meta", "missing_client_capabilities_meta"]
)
def test_missing_required_meta_is_invalid_params_for_raw_json_and_http(name: str) -> None:
    request, headers = request_vector(name)
    headers["Accept"] = STANDARD_ACCEPT
    with _error(-32602, "InvalidParams"):
        validate_modern_request(deepcopy(request))
    with _error(-32602, "InvalidParams") as caught:
        validate_http_request(request, headers)
    assert caught.value.http_status == HTTPStatus.BAD_REQUEST


def test_missing_header_and_present_value_mismatch_are_header_errors() -> None:
    request, headers = request_vector("discover")
    del headers["MCP-Protocol-Version"]
    with _error(-32020, "HeaderMismatch"):
        validate_http_request(deepcopy(request), headers)

    request, headers = request_vector("discover")
    headers["MCP-Protocol-Version"] = "2025-11-25"
    with _error(-32020, "HeaderMismatch"):
        validate_http_request(request, headers)


def test_initialize_is_an_unknown_modern_method_without_session_state() -> None:
    request, headers = request_vector("initialize")
    headers["Accept"] = STANDARD_ACCEPT
    with _error(-32601, "MethodNotFound"):
        validate_http_request(request, headers)


@pytest.mark.parametrize("vector", header_vectors("valid"), ids=lambda item: item["name"])
def test_canonical_header_values_round_trip(vector: dict[str, str]) -> None:
    request, headers = request_vector("tools_call")
    request["params"]["name"] = vector["body"]
    headers["Mcp-Name"] = vector["header"]

    binding = validate_http_request(request, headers)

    assert binding.name == vector["body"]
    assert decode_mcp_name(vector["header"]) == vector["body"]
    if vector["name"] != "safe_ascii_encoded":
        assert encode_mcp_name(vector["body"]) == vector["header"]


@pytest.mark.parametrize("vector", header_vectors("invalid"), ids=lambda item: item["name"])
def test_noncanonical_or_mismatched_headers_fail_closed(vector: dict[str, str]) -> None:
    request, headers = request_vector("tools_call")
    request["params"]["name"] = vector["body"]
    headers["Mcp-Name"] = vector["header"]

    with _error(-32020, "HeaderMismatch") as caught:
        validate_http_request(request, headers)
    assert vector["reason"] in str(caught.value)


@pytest.mark.parametrize("name", VALID_RESULTS)
def test_valid_raw_results_and_extension_values(name: str) -> None:
    vector = result_vector(name)
    request, _ = request_vector(vector["request"])
    original = deepcopy(vector["value"])

    result = classify_result(vector["value"], method=vector["method"], request=request)

    assert result.kind == vector["expect"]["kind"]
    assert result.shape == vector["expect"]["shape"]
    assert result.cache_ttl_ms == vector["expect"].get("cacheTtlMs")
    assert result.task_ttl_ms == vector["expect"].get("taskTtlMs")
    assert vector["value"] == original


@pytest.mark.parametrize(
    "name",
    [
        "unknown_core_result_type",
        "unknown_core_content_type",
        "unknown_task_status",
        "missing_result_type",
        "malformed_create_task",
        "unprefixed_core_extension_field",
    ],
)
def test_malformed_raw_results_fail_closed(name: str) -> None:
    vector = result_vector(name)
    request, _ = request_vector(vector["request"])
    with _error(-32603, "InvalidResult") as caught:
        classify_result(vector["value"], method=vector["method"], request=request)
    assert vector["expectError"] in str(caught.value)


def test_task_result_requires_current_declaration_and_tools_call() -> None:
    vector = result_vector("create_task")
    request, _ = request_vector("tools_call")
    with _error(-32021, "MissingRequiredClientCapability"):
        classify_result(vector["value"], method="tools/call", request=request)

    declared, _ = request_vector("tools_call_tasks")
    assert classify_result(vector["value"], method="tools/call", request=declared).kind == "task"
    with _error(-32021, "MissingRequiredClientCapability"):
        classify_result(vector["value"], method="tools/call", request=request)

    resource_request, _ = request_vector("resources_read_tasks")
    with _error(-32603, "InvalidResult"):
        classify_result(vector["value"], method="resources/read", request=resource_request)


@pytest.mark.parametrize("name", ["tasks_get", "tasks_update", "tasks_cancel"])
def test_task_methods_require_declaration(name: str) -> None:
    request, headers = request_vector(name)
    request["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"] = {}
    with _error(-32021, "MissingRequiredClientCapability"):
        validate_http_request(request, headers)


def test_task_update_requires_input_responses_in_raw_json_and_http() -> None:
    request, headers = request_vector("tasks_update")
    del request["params"]["inputResponses"]
    with _error(-32602, "InvalidParams"):
        validate_modern_request(deepcopy(request))
    with _error(-32602, "InvalidParams"):
        validate_http_request(request, headers)


def test_missing_tasks_error_has_required_capability_data() -> None:
    error = missing_tasks_capability_error()
    assert error.code == MISSING_REQUIRED_CLIENT_CAPABILITY
    assert error.data == {
        "requiredCapabilities": {"extensions": {"io.modelcontextprotocol/tasks": {}}}
    }


def test_raw_json_parse_and_envelope_errors() -> None:
    with _error(-32700, "ParseError"):
        parse_raw_json("{")
    with _error(-32700, "ParseError"):
        parse_raw_json('{"jsonrpc":"2.0","jsonrpc":"1.0"}')
    request, _ = request_vector("unsupported_jsonrpc_version")
    with _error(-32600, "InvalidRequest"):
        validate_modern_request(request)
