from __future__ import annotations

from dataclasses import dataclass, field
from http import HTTPStatus

import pytest
from pytest_bdd import given, parsers, then, when
from raw_vectors import request_vector

from ars.domains.mcp.protocol.raw_headers import (
    HEADER_MISMATCH,
    RawHttpBinding,
    RawProtocolError,
    validate_http_request,
)


@dataclass
class HttpAcceptState:
    request: dict[str, object] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    binding: RawHttpBinding | None = None
    error: RawProtocolError | None = None


@pytest.fixture
def http_accept_state() -> HttpAcceptState:
    return HttpAcceptState()


@given("a valid raw modern MCP HTTP request")
def valid_raw_modern_request(http_accept_state: HttpAcceptState) -> None:
    http_accept_state.request, http_accept_state.headers = request_vector("discover")
    assert http_accept_state.request["method"] == "server/discover"
    assert http_accept_state.headers["Mcp-Method"] == "server/discover"


@given(parsers.parse('the HTTP Accept header is "{accept}"'))
def set_accept_header(http_accept_state: HttpAcceptState, accept: str) -> None:
    if accept == "<absent>":
        http_accept_state.headers.pop("Accept", None)
    else:
        http_accept_state.headers["Accept"] = accept


@when("the raw HTTP binding is checked")
def check_raw_http_binding(http_accept_state: HttpAcceptState) -> None:
    http_accept_state.binding = None
    http_accept_state.error = None
    try:
        http_accept_state.binding = validate_http_request(
            http_accept_state.request,
            http_accept_state.headers,
        )
    except RawProtocolError as error:
        http_accept_state.error = error


@then("the binding is valid")
def binding_is_valid(http_accept_state: HttpAcceptState) -> None:
    assert http_accept_state.error is None
    assert http_accept_state.binding is not None
    assert http_accept_state.binding.method == "server/discover"
    assert http_accept_state.binding.path == "/mcp"


@then("the binding is rejected as not acceptable")
def binding_is_not_acceptable(http_accept_state: HttpAcceptState) -> None:
    assert http_accept_state.binding is None
    error = http_accept_state.error
    assert error is not None
    assert error.http_status == HTTPStatus.BAD_REQUEST
    assert error.code == HEADER_MISMATCH
    assert error.identity == "HeaderMismatch"
