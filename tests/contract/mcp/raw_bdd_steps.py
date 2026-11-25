from __future__ import annotations

import ast
import json
import socket
from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass, field
from http import HTTPStatus
from pathlib import Path
from typing import Any

import pytest
from pytest_bdd import given, parsers, then, when
from raw_vectors import request_vector, result_vector

from ars.domains.mcp.protocol.raw_headers import (
    CLIENT_CAPABILITIES_META,
    HEADER_MISMATCH,
    MISSING_REQUIRED_CLIENT_CAPABILITY,
    PROTOCOL_VERSION_META,
    RawHttpBinding,
    RawProtocolError,
    missing_tasks_capability_error,
    parse_raw_json,
    tasks_declared,
    validate_http_request,
    validate_modern_request,
)
from ars.domains.mcp.protocol.raw_results import RawResult, classify_result

EXPECTED_LEGACY_VECTOR_COUNT = 2


@dataclass
class RawState:
    request: dict[str, Any] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    result: dict[str, Any] = field(default_factory=dict)
    method: str | None = None
    response_media_type: str = "application/json"
    http_method: str = "POST"
    path: str = "/mcp"
    outcome: Any = None
    error: RawProtocolError | None = None
    errors: list[RawProtocolError] = field(default_factory=list)
    original: Any = None
    vector_name: str | None = None
    raw_text: str = ""
    previous_request: dict[str, Any] | None = None


@pytest.fixture
def state() -> RawState:
    return RawState()


def _capture(state: RawState, operation: Callable[[], Any]) -> None:
    state.outcome = None
    state.error = None
    try:
        state.outcome = operation()
    except RawProtocolError as error:
        state.error = error


def _check_http(state: RawState) -> None:
    _capture(
        state,
        lambda: validate_http_request(
            state.request,
            state.headers,
            http_method=state.http_method,
            path=state.path,
            response_media_type=state.response_media_type,
        ),
    )


def _check_result(state: RawState) -> None:
    method = state.method or state.request["method"]
    _capture(state, lambda: classify_result(state.result, method=method, request=state.request))


def _error(state: RawState) -> RawProtocolError:
    assert state.error is not None
    assert state.outcome is None
    return state.error


def _error_data(state: RawState) -> dict[str, Any]:
    data = _error(state).data
    assert data is not None
    return data


def _load_request(state: RawState, name: str) -> None:
    state.request, state.headers = request_vector(name)
    state.method = state.request["method"]


def _load_result(state: RawState, name: str) -> None:
    vector = result_vector(name)
    _load_request(state, vector["request"])
    state.method = vector["method"]
    state.result = vector["value"]
    state.original = deepcopy(state.result)


@given('raw MCP golden vectors under "tests/contract/mcp/vectors"')
def raw_vectors_exist() -> None:
    root = Path("tests/contract/mcp/vectors")
    assert {path.name for path in root.glob("*.json")} == {
        "request_vectors.json",
        "result_vectors.json",
        "header_vectors.json",
        "protocol_regressions.json",
    }


@given("the raw vector harness has no generated MCP model imports")
def raw_harness_has_no_generated_imports() -> None:
    root = Path(__file__).resolve().parents[3]
    paths = [
        root / "src/ars/domains/mcp/protocol/raw_headers.py",
        root / "src/ars/domains/mcp/protocol/raw_results.py",
        root / "src/ars/domains/mcp/protocol/raw_content.py",
        root / "src/ars/domains/mcp/protocol/raw_input.py",
        root / "src/ars/domains/mcp/protocol/raw_accept.py",
        root / "src/ars/domains/mcp/protocol/raw_capabilities.py",
        root / "src/ars/domains/mcp/protocol/_naming.py",
        Path(__file__).with_name("raw_vectors.py"),
        Path(__file__),
    ]
    for path in paths:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            modules: list[str] = []
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                modules = [node.module]
            for module in modules:
                if module.startswith("ars.domains.mcp.protocol"):
                    assert module.rsplit(".", 1)[-1] in {
                        "_naming",
                        "raw_headers",
                        "raw_results",
                        "raw_content",
                        "raw_input",
                        "raw_accept",
                        "raw_capabilities",
                    }
                assert "generated" not in module


@given("network access is disabled")
def disable_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def denied(*args: object, **kwargs: object) -> None:
        raise AssertionError("raw vector test attempted network access")

    monkeypatch.setattr(socket, "create_connection", denied)


@given("the following raw JSON request")
def raw_json_request(state: RawState, docstring: str) -> None:
    state.request = parse_raw_json(docstring)
    state.method = state.request["method"]


@given("the following raw JSON result")
def raw_json_result(state: RawState, docstring: str) -> None:
    state.result = parse_raw_json(docstring)
    state.original = deepcopy(state.result)


@when("the request is checked against the raw modern protocol contract")
def check_modern_request(state: RawState) -> None:
    _capture(state, lambda: validate_modern_request(state.request))


@then("the request is valid without any prior initialize request")
def request_valid_without_initialize(state: RawState) -> None:
    assert state.error is None
    assert state.outcome["method"] == "server/discover"


@then("the client capabilities are read from this request only")
def capabilities_are_per_request(state: RawState) -> None:
    meta = state.outcome["params"]["_meta"]
    assert meta[CLIENT_CAPABILITIES_META] == {}
    assert state.previous_request is None


@when("the result is checked against the raw DiscoverResult contract")
def check_discover_result(state: RawState) -> None:
    _load_request(state, "discover")
    state.method = "server/discover"
    _check_result(state)


@then("the result is a valid complete DiscoverResult")
def valid_discover_result(state: RawState) -> None:
    assert state.error is None
    assert state.outcome == RawResult("complete", "DiscoverResult", cache_ttl_ms=0)


@then("the server capabilities are read only from capabilities")
def discover_capabilities_location(state: RawState) -> None:
    assert state.result["capabilities"] == {
        "tools": {},
        "extensions": {"io.modelcontextprotocol/tasks": {}},
    }


@then("both reverse-domain extension values are deeply equal to their original JSON")
def discover_extensions_preserved(state: RawState) -> None:
    assert state.result["_meta"]["com.example.vendor/discovery"] == {
        "region": "test",
        "degraded": False,
    }
    assert state.result["com.example.vendor/resultExtension"] == {"values": [1, None, True]}
    assert state.result == state.original


@given(parsers.parse('a raw request with method "{method}" and protocol version "{version}"'))
def raw_method_request(state: RawState, method: str, version: str) -> None:
    _load_request(state, "initialize")
    state.request["method"] = method
    state.headers["Mcp-Method"] = method
    state.request["params"]["_meta"][PROTOCOL_VERSION_META] = version


@then("the request is rejected as an unknown modern method")
def unknown_modern_method(state: RawState) -> None:
    error = _error(state)
    assert (error.code, error.identity) == (-32601, "MethodNotFound")


@then("no initialize capability or session state is created")
def no_initialize_state(state: RawState) -> None:
    assert not hasattr(state, "session")
    assert "MCP-Session-Id" not in state.headers


@when("the result is checked against the raw InputRequiredResult contract")
def check_input_required(state: RawState) -> None:
    _load_request(state, "tools_call")
    _check_result(state)


@then("the result is classified as input_required")
def input_required_classified(state: RawState) -> None:
    assert state.error is None
    assert state.outcome.kind == "input_required"


@then("it is not classified as complete")
def input_required_not_complete(state: RawState) -> None:
    assert state.outcome.kind != "complete"


@then("cache fields ttlMs and cacheScope are absent")
def input_required_has_no_cache(state: RawState) -> None:
    assert "ttlMs" not in state.result and "cacheScope" not in state.result
    assert state.outcome.cache_ttl_ms is None


@then("the reverse-domain extension is preserved")
def input_required_extension(state: RawState) -> None:
    assert state.result["com.example.vendor/inputMetadata"] == {"retryable": True}
    assert state.result == state.original


@given(parsers.parse('the raw JSON golden vector "{vector_name}"'))
def malformed_raw_vector(state: RawState, vector_name: str) -> None:
    state.vector_name = vector_name
    if vector_name == "malformed_json_syntax":
        state.raw_text = "{"
    elif vector_name in {
        "unsupported_jsonrpc_version",
        "missing_protocol_version_meta",
        "missing_client_capabilities_meta",
    }:
        _load_request(state, vector_name)
    else:
        _load_result(state, vector_name)


@when("the vector is checked against the raw modern protocol contract")
def check_malformed_raw_vector(state: RawState) -> None:
    if state.vector_name == "malformed_json_syntax":
        _capture(state, lambda: parse_raw_json(state.raw_text))
    elif not state.result:
        check_modern_request(state)
    else:
        _check_result(state)


@then(parsers.parse('raw validation fails with "{expected_failure}"'))
def raw_validation_failure(state: RawState, expected_failure: str) -> None:
    error = _error(state)
    expected = {
        "JSON parse error -32700": (-32700, "JSON parse error"),
        "invalid JSON-RPC request": (-32600, "jsonrpc"),
        "required protocolVersion": (-32602, "protocolVersion"),
        "required clientCapabilities": (-32602, "clientCapabilities"),
        "required resultType": (-32603, "required resultType"),
        "unknown resultType": (-32603, "unknown resultType"),
        "unknown content type": (-32603, "unknown content type"),
        "unknown core field": (-32603, "unknown core field"),
    }
    code, fragment = expected[expected_failure]
    assert error.code == code
    assert fragment in str(error)


@then("no successful protocol result is produced")
def no_successful_raw_result(state: RawState) -> None:
    assert state.outcome is None


@given(parsers.parse('a valid raw server/discover HTTP request with response media type "{media}"'))
def discover_http_request(state: RawState, media: str) -> None:
    _load_request(state, "discover")
    state.response_media_type = media


@when("the HTTP binding is checked against the raw modern transport contract")
def check_http_binding(state: RawState) -> None:
    _check_http(state)


@then("the request uses POST on the single MCP endpoint")
def single_post_endpoint(state: RawState) -> None:
    assert state.error is None
    assert state.http_method == "POST" and state.outcome.path == "/mcp"


@then("the MCP-Protocol-Version header equals the body protocolVersion")
def http_version_matches(state: RawState) -> None:
    body = state.request["params"]["_meta"][PROTOCOL_VERSION_META]
    assert state.headers["MCP-Protocol-Version"] == body == state.outcome.protocol_version


@then(parsers.parse('the Mcp-Method header equals "{method}"'))
def http_method_matches(state: RawState, method: str) -> None:
    assert state.headers["Mcp-Method"] == method == state.outcome.method


@then(parsers.parse('the response media type is "{media}"'))
def response_media_type(state: RawState, media: str) -> None:
    assert state.outcome.response_media_type == media


@then("no initialize, protocol session, GET stream, or Last-Event-ID is required")
def no_legacy_transport_required(state: RawState) -> None:
    assert state.http_method == "POST"
    assert not {"MCP-Session-Id", "Last-Event-ID"}.intersection(state.headers)


@given("raw HTTP vectors for a GET stream and Last-Event-ID resumption")
def legacy_http_vectors(state: RawState) -> None:
    _load_request(state, "discover")


@when("they are checked against the raw modern transport contract")
def check_legacy_http_vectors(state: RawState) -> None:
    state.errors = []
    for use_get in (True, False):
        try:
            if use_get:
                validate_http_request(state.request, state.headers, http_method="GET")
            else:
                validate_http_request(state.request, state.headers | {"Last-Event-ID": "1"})
        except RawProtocolError as error:
            state.errors.append(error)


@then("neither vector is a valid modern MCP transport exchange")
def legacy_http_vectors_rejected(state: RawState) -> None:
    assert len(state.errors) == EXPECTED_LEGACY_VECTOR_COUNT
    assert all(error.identity == "InvalidTransport" for error in state.errors)


@then("no modern session or resumption state is inferred")
def no_resumption_state(state: RawState) -> None:
    assert not hasattr(state, "session")


@given(
    parsers.parse('a raw modern request with header version "{header}" and body version "{body}"')
)
def http_versions(state: RawState, header: str, body: str) -> None:
    _load_request(state, "discover")
    if header == "<absent>":
        del state.headers["MCP-Protocol-Version"]
    else:
        state.headers["MCP-Protocol-Version"] = header
    if body == "<absent>":
        del state.request["params"]["_meta"][PROTOCOL_VERSION_META]
    else:
        state.request["params"]["_meta"][PROTOCOL_VERSION_META] = body


@given(parsers.parse('a raw request whose header and body both select "{version}"'))
def same_unsupported_version(state: RawState, version: str) -> None:
    http_versions(state, version, version)


@when("the HTTP version binding is checked")
def check_http_version(state: RawState) -> None:
    _check_http(state)


@then("the HTTP status is 400")
def http_status_400(state: RawState) -> None:
    assert _error(state).http_status == HTTPStatus.BAD_REQUEST


@then(parsers.parse("the JSON-RPC error code is {code:d}"))
def jsonrpc_error_code(state: RawState, code: int) -> None:
    assert _error(state).code == code


@then(parsers.parse('the error identity is "{identity}"'))
def error_identity(state: RawState, identity: str) -> None:
    assert _error(state).identity == identity


@then("the error data contains supported")
def unsupported_error_has_supported(state: RawState) -> None:
    data = _error_data(state)
    assert "supported" in data
    assert "requested" in data


@then(parsers.parse('supported contains "{version}"'))
def supported_contains(state: RawState, version: str) -> None:
    assert version in _error_data(state)["supported"]


@given(parsers.parse('a valid raw HTTP request for method "{method}" with body name "search"'))
def valid_named_http_request(state: RawState, method: str) -> None:
    assert method == "tools/call"
    _load_request(state, "tools_call")


@when(parsers.parse('its "{header}" header is set to "{value}"'))
def set_named_header(state: RawState, header: str, value: str) -> None:
    if value == "<absent>":
        state.headers.pop(header, None)
    else:
        state.headers[header] = value


@given(parsers.parse('a valid raw tools/call request whose body name is "{name}"'))
def valid_named_tool(state: RawState, name: str) -> None:
    _load_request(state, "tools_call")
    state.request["params"]["name"] = name
    state.headers["Mcp-Name"] = name


@given(parsers.parse('its lowercase "mcp-name" header is "{value}"'))
def lowercase_name_header(state: RawState, value: str) -> None:
    del state.headers["Mcp-Name"]
    state.headers["mcp-name"] = value


@when("the HTTP routing headers are checked")
def check_routing_headers(state: RawState) -> None:
    _check_http(state)


@then("the header binding is valid")
def valid_header_binding(state: RawState) -> None:
    assert state.error is None
    assert isinstance(state.outcome, RawHttpBinding)


@given(parsers.parse("a raw tools/call request whose body name is the JSON string '{name}'"))
def json_named_tool(state: RawState, name: str) -> None:
    normalized = name.replace("\n", "\\n").replace("\r", "\\r")
    valid_named_tool(state, json.loads(normalized))


@given(parsers.parse('its Mcp-Name header is "{value}"'))
def set_mcp_name(state: RawState, value: str) -> None:
    if value == "<absent>":
        state.headers.pop("Mcp-Name", None)
    else:
        state.headers["Mcp-Name"] = value


@then("the decoded header name is deeply equal to the body name")
def decoded_name_matches(state: RawState) -> None:
    assert state.outcome.name == state.request["params"]["name"]


@then("no decoded name is routed")
def no_decoded_name(state: RawState) -> None:
    assert state.outcome is None


@given(
    parsers.parse('a raw tools/call request whose Tasks extension declaration is "{declaration}"')
)
def tools_call_declaration(state: RawState, declaration: str) -> None:
    _load_request(state, "tools_call_tasks" if declaration == "declared" else "tools_call")


@given(parsers.parse('a raw tools/call result with resultType "{kind}"'))
def tools_call_result(state: RawState, kind: str) -> None:
    state.result = result_vector("call_complete" if kind == "complete" else "create_task")["value"]


@when("the raw Tasks capability and result binding are checked")
def check_tasks_result_binding(state: RawState) -> None:
    _check_result(state)


@then(parsers.parse('the result classification is "{classification}"'))
def tasks_result_classification(state: RawState, classification: str) -> None:
    if classification == "invalid undeclared task":
        assert _error(state).code == MISSING_REQUIRED_CLIENT_CAPABILITY
        return
    expected = {
        "complete CallToolResult": ("complete", "CallToolResult"),
        "valid CreateTaskResult": ("task", "CreateTaskResult"),
    }
    assert state.error is None
    assert (state.outcome.kind, state.outcome.shape) == expected[classification]


@given("one raw tools/call request declared the Tasks extension")
def previous_tasks_declaration(state: RawState) -> None:
    state.previous_request, _ = request_vector("tools_call_tasks")
    assert tasks_declared(state.previous_request)


@given("the current raw tools/call request has no Tasks declaration")
def current_tasks_absent(state: RawState) -> None:
    _load_request(state, "tools_call")


@given(parsers.parse('the current response has resultType "{kind}"'))
def current_task_response(state: RawState, kind: str) -> None:
    assert kind == "task"
    state.result = result_vector("create_task")["value"]


@then("the current response is rejected as an invalid undeclared task")
def current_task_rejected(state: RawState) -> None:
    assert _error(state).code == MISSING_REQUIRED_CLIENT_CAPABILITY
    assert state.previous_request is not None


@given("a raw resources/read request that declares the Tasks extension")
def resource_tasks_request(state: RawState) -> None:
    _load_request(state, "resources_read_tasks")


@given(parsers.parse('a raw response with resultType "{kind}"'))
def raw_task_response(state: RawState, kind: str) -> None:
    current_task_response(state, kind)


@then("the response is rejected because Tasks only augments tools/call in this release")
def tasks_method_rejected(state: RawState) -> None:
    assert "only augments tools/call" in str(_error(state))


@given("a raw tools/call request without a Tasks declaration")
def tools_call_without_tasks(state: RawState) -> None:
    _load_request(state, "tools_call")


@given("the server cannot complete it without returning a task")
def task_is_required(state: RawState) -> None:
    assert not tasks_declared(state.request)


@when("the raw Tasks capability error is constructed")
def construct_tasks_error(state: RawState) -> None:
    state.error = missing_tasks_capability_error()
    state.outcome = None


@then(
    parsers.parse(
        'error data requiredCapabilities extensions contains "{extension}" with an empty object'
    )
)
def required_tasks_error_data(state: RawState, extension: str) -> None:
    extensions = _error_data(state)["requiredCapabilities"]["extensions"]
    assert extensions == {extension: {}}


@given(parsers.parse('a raw "{method}" request with taskId "{task_id}" and a Tasks declaration'))
def task_method_request(state: RawState, method: str, task_id: str) -> None:
    _load_request(state, method.replace("/", "_"))
    state.request["params"]["taskId"] = task_id
    state.headers["Mcp-Name"] = task_id


@given(parsers.parse('a raw "{method}" request with taskId "{task_id}" and no Tasks declaration'))
def task_method_without_declaration(state: RawState, method: str, task_id: str) -> None:
    task_method_request(state, method, task_id)
    state.request["params"]["_meta"][CLIENT_CAPABILITIES_META] = {}


@when("the raw Tasks HTTP binding is checked")
def check_task_http_binding(state: RawState) -> None:
    _check_http(state)


@then(parsers.parse('the binding outcome is "{outcome}"'))
def task_binding_outcome(state: RawState, outcome: str) -> None:
    if outcome == "valid":
        assert state.error is None and state.outcome.name == "task-123"
    else:
        assert outcome == "HeaderMismatch -32020"
        assert _error(state).code == HEADER_MISMATCH


@when("the raw Tasks capability requirement is checked")
def check_tasks_capability_requirement(state: RawState) -> None:
    _capture(state, lambda: validate_modern_request(state.request))


@given("a raw tools/call request that declares the Tasks extension")
def declared_tools_call(state: RawState) -> None:
    _load_request(state, "tools_call_tasks")


@given("a task result missing the required taskId and ttlMs fields")
def malformed_task_result(state: RawState) -> None:
    state.result = result_vector("malformed_create_task")["value"]


@when("the raw Tasks result is checked")
def check_raw_tasks_result(state: RawState) -> None:
    _check_result(state)


@then("raw validation fails at taskId and ttlMs")
def malformed_task_fields(state: RawState) -> None:
    message = str(_error(state))
    assert "required taskId" in message and "required ttlMs" in message


@then("no task success is returned")
def no_task_success(state: RawState) -> None:
    assert state.outcome is None


@given(parsers.parse('a valid raw "{method}" response with resultType "complete"'))
def valid_task_method_result(state: RawState, method: str) -> None:
    names = {"tasks/get": "get_task", "tasks/update": "update_task", "tasks/cancel": "cancel_task"}
    _load_result(state, names[method])


@then(parsers.parse('the response is a valid complete result for "{method}"'))
def valid_complete_task_method(state: RawState, method: str) -> None:
    expected = "GetTaskResult" if method == "tasks/get" else "TaskAcknowledgementResult"
    assert state.error is None
    assert (state.outcome.kind, state.outcome.shape) == ("complete", expected)


@then("the response is not classified as a CreateTaskResult")
def not_create_task_result(state: RawState) -> None:
    assert state.outcome.shape != "CreateTaskResult"


@given(
    parsers.parse(
        'a valid raw tasks/get response with resultType "complete" and task ttlMs {ttl:d}'
    )
)
def task_get_with_ttl(state: RawState, ttl: int) -> None:
    _load_result(state, "get_task")
    state.result["ttlMs"] = ttl


@then("its task lifecycle ttlMs is not interpreted as a cache TTL")
def task_ttl_is_not_cache_ttl(state: RawState) -> None:
    assert state.outcome.task_ttl_ms == state.result["ttlMs"]
    assert state.outcome.cache_ttl_ms is None


@then("cacheScope is absent")
def task_cache_scope_absent(state: RawState) -> None:
    assert "cacheScope" not in state.result
