from __future__ import annotations

import json
from collections.abc import Callable
from http import HTTPStatus
from pathlib import Path
from typing import Any

import pytest
from raw_vectors import request_vector

from ars.domains.mcp.protocol.raw_headers import (
    _MODERN_METHODS,
    CLIENT_CAPABILITIES_META,
    RawProtocolError,
    validate_http_request,
    validate_modern_request,
)
from ars.domains.mcp.protocol.raw_results import classify_result

ROOT = Path(__file__).resolve().parents[3]
REVIEW_METHODS = ("completion/complete", "resources/templates/list", "subscriptions/listen")
TASK_METHODS = {"tasks/get", "tasks/update", "tasks/cancel"}


def _core_methods() -> set[str]:
    schema = json.loads(
        (ROOT / "contracts/mcp/2026-07-28/core/schema.json").read_text(encoding="utf-8")
    )
    methods = set()
    for reference in schema["$defs"]["ClientRequest"]["anyOf"]:
        name = reference["$ref"].rsplit("/", 1)[-1]
        methods.add(schema["$defs"][name]["properties"]["method"]["const"])
    return methods


def _request(method: str) -> tuple[dict[str, Any], dict[str, str]]:
    vectors = {
        "completion/complete": "completion_complete",
        "resources/templates/list": "resource_templates_list",
        "subscriptions/listen": "subscriptions_listen",
        "tools/call": "tools_call",
    }
    request, headers = request_vector(vectors.get(method, "discover"))
    request["method"] = method
    headers["Mcp-Method"] = method
    if method == "prompts/get":
        request["params"]["name"] = "review"
        request["params"].pop("arguments", None)
        headers["Mcp-Name"] = "review"
    elif method == "resources/read":
        request["params"].pop("name", None)
        request["params"].pop("arguments", None)
        request["params"]["uri"] = "file:///tmp/example.txt"
        headers["Mcp-Name"] = "file:///tmp/example.txt"
    return request, headers


def _error(code: int, identity: str, operation: Callable[[], Any]) -> RawProtocolError:
    with pytest.raises(RawProtocolError) as caught:
        operation()
    assert caught.value.code == code
    assert caught.value.identity == identity
    return caught.value


def test_modern_allowlist_equals_frozen_client_request_union_plus_tasks() -> None:
    assert _core_methods() == {
        "server/discover",
        "resources/list",
        "resources/templates/list",
        "resources/read",
        "subscriptions/listen",
        "prompts/list",
        "prompts/get",
        "tools/list",
        "tools/call",
        "completion/complete",
    }
    assert _core_methods() | TASK_METHODS == _MODERN_METHODS
    assert "initialize" not in _MODERN_METHODS
    assert "ping" not in _MODERN_METHODS


@pytest.mark.parametrize("method", sorted(_core_methods()))
def test_every_frozen_client_request_method_has_valid_raw_json_and_http(method: str) -> None:
    request, headers = _request(method)
    media_type = "text/event-stream" if method == "subscriptions/listen" else "application/json"

    assert validate_modern_request(request) == request
    binding = validate_http_request(request, headers, response_media_type=media_type)

    assert binding.method == method
    assert binding.response_media_type == media_type


@pytest.mark.parametrize("method", REVIEW_METHODS)
def test_reviewed_methods_still_require_client_capabilities(method: str) -> None:
    request, headers = _request(method)
    del request["params"]["_meta"][CLIENT_CAPABILITIES_META]

    _error(-32602, "InvalidParams", lambda: validate_modern_request(request))
    _error(-32602, "InvalidParams", lambda: validate_http_request(request, headers))


@pytest.mark.parametrize("method", REVIEW_METHODS)
def test_unsupported_deep_result_is_invalid_result_not_unknown_method(method: str) -> None:
    """Envelope recognition never claims a service-level MethodNotFound fallback."""

    error = _error(
        -32603,
        "InvalidResult",
        lambda: classify_result({"resultType": "complete"}, method=method),
    )
    assert "no raw complete-result validator" in str(error)
    assert error.identity == "InvalidResult"


@pytest.mark.parametrize("method", ["initialize", "ping"])
def test_legacy_or_removed_methods_are_not_modern(method: str) -> None:
    request, headers = _request("server/discover")
    request["method"] = method
    headers["Mcp-Method"] = method

    _error(-32601, "MethodNotFound", lambda: validate_modern_request(request))
    _error(-32601, "MethodNotFound", lambda: validate_http_request(request, headers))


@pytest.mark.parametrize("media_type", [[], {}])
def test_non_string_response_media_is_invalid_transport(media_type: Any) -> None:
    request, headers = _request("server/discover")
    error = _error(
        -32600,
        "InvalidTransport",
        lambda: validate_http_request(request, headers, response_media_type=media_type),
    )
    assert error.http_status == HTTPStatus.NOT_ACCEPTABLE
