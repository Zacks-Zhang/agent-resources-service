from __future__ import annotations

import importlib
import os
import subprocess
import sys
from copy import deepcopy
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from pytest_bdd import given, parsers, then, when
from raw_vectors import request_vector, result_vector

from ars.domains.mcp.protocol._naming import (
    is_extension_key,
    is_free_form_extension_key,
)
from ars.domains.mcp.protocol.raw_headers import RawProtocolError
from ars.domains.mcp.protocol.raw_results import classify_result as classify_raw_result

ROOT = Path(__file__).resolve().parents[3]
INVALID_RESULT = (-32603, "InvalidResult")


@dataclass
class ExtensionNamespaceState:
    result: dict[str, Any] = field(default_factory=dict)
    request: dict[str, Any] = field(default_factory=dict)
    method: str = "tools/call"
    extension_key: str | None = None
    original: dict[str, Any] = field(default_factory=dict)
    raw_outcome: Any = None
    typed_outcome: Any = None
    raw_error: RawProtocolError | None = None
    typed_error: Exception | None = None
    completed: subprocess.CompletedProcess[str] | None = None


@pytest.fixture
def extension_namespace_state() -> ExtensionNamespaceState:
    return ExtensionNamespaceState()


def _load_result(
    state: ExtensionNamespaceState,
    *,
    result_name: str,
    request_name: str,
    method: str,
) -> None:
    state.result = result_vector(result_name)["value"]
    state.request = request_vector(request_name)[0]
    state.method = method
    state.original = deepcopy(state.result)


def _classify_both(state: ExtensionNamespaceState) -> None:
    state.raw_outcome = None
    state.typed_outcome = None
    state.raw_error = None
    state.typed_error = None
    try:
        state.raw_outcome = classify_raw_result(
            state.result,
            method=state.method,
            request=state.request,
        )
    except RawProtocolError as error:
        state.raw_error = error
    try:
        typed = importlib.import_module("ars.domains.mcp.protocol.typed")
        state.typed_outcome = typed.classify_result(state.result)
    except ValueError as error:
        state.typed_error = error


def _assert_both_reject(state: ExtensionNamespaceState) -> None:
    raw_error = state.raw_error
    typed_error = state.typed_error
    assert raw_error is not None
    assert state.raw_outcome is None
    assert (raw_error.code, raw_error.identity) == INVALID_RESULT
    assert raw_error.data is not None
    assert raw_error.data["field"] == state.extension_key
    assert typed_error is not None
    assert state.typed_outcome is None
    assert "invalid result extension key" in str(typed_error)


@given("a complete CallToolResult with a legal reverse-domain extension")
def complete_result_with_legal_extension(
    extension_namespace_state: ExtensionNamespaceState,
) -> None:
    _load_result(
        extension_namespace_state,
        result_name="call_complete",
        request_name="tools_call",
        method="tools/call",
    )
    state = extension_namespace_state
    state.result["com.example.vendor/name"] = {
        "values": [1, None, True],
        "nested": {"score": 1.5},
    }
    state.result.setdefault("_meta", {})["com.example.vendor/meta"] = {
        "trace": ["one", {"ok": False}],
        "count": 2,
    }
    state.original = deepcopy(state.result)


@when("both raw and typed validators accept the result")
def validators_accept_result(extension_namespace_state: ExtensionNamespaceState) -> None:
    _classify_both(extension_namespace_state)


@then("the extension and legal _meta data remain deeply equal")
def legal_extension_remains_equal(extension_namespace_state: ExtensionNamespaceState) -> None:
    state = extension_namespace_state
    assert state.raw_error is None
    assert state.typed_error is None
    assert state.raw_outcome is not None
    assert state.typed_outcome is not None
    assert state.result == state.original
    dumped = state.typed_outcome.model_dump(mode="json", by_alias=True, exclude_none=True)
    assert dumped["com.example.vendor/name"] == {
        "values": [1, None, True],
        "nested": {"score": 1.5},
    }
    assert dumped["_meta"]["com.example.vendor/meta"] == {
        "trace": ["one", {"ok": False}],
        "count": 2,
    }


@given(parsers.parse('a complete result with top-level extension "{key}"'))
def complete_result_with_extension(
    extension_namespace_state: ExtensionNamespaceState,
    key: str,
) -> None:
    _load_result(
        extension_namespace_state,
        result_name="call_complete",
        request_name="tools_call",
        method="tools/call",
    )
    extension_namespace_state.extension_key = key
    extension_namespace_state.result[key] = {"must": "not be accepted"}
    extension_namespace_state.original = deepcopy(extension_namespace_state.result)


@when("both raw and typed validators classify the result")
def validators_classify_result(extension_namespace_state: ExtensionNamespaceState) -> None:
    _classify_both(extension_namespace_state)


@then("both validators reject the reserved extension")
def both_reject_reserved_extension(
    extension_namespace_state: ExtensionNamespaceState,
) -> None:
    _assert_both_reject(extension_namespace_state)


@then("both validators reject the extension")
def both_reject_malformed_extension(
    extension_namespace_state: ExtensionNamespaceState,
) -> None:
    _assert_both_reject(extension_namespace_state)


@given("ServerCapabilities with extensions for tasks and OAuth")
def capabilities_with_official_extensions(
    extension_namespace_state: ExtensionNamespaceState,
) -> None:
    _load_result(
        extension_namespace_state,
        result_name="discover_complete",
        request_name="discover",
        method="server/discover",
    )
    state = extension_namespace_state
    state.result["capabilities"]["extensions"] = {
        "io.modelcontextprotocol/tasks": {},
        "io.modelcontextprotocol/oauth-client-credentials": {
            "profiles": ["confidential"],
            "nested": {"enabled": True},
        },
        "com.example.vendor/extension": {"enabled": True},
    }
    state.original = deepcopy(state.result)


@when("both raw and typed validators accept capabilities")
def validators_accept_capabilities(extension_namespace_state: ExtensionNamespaceState) -> None:
    _classify_both(extension_namespace_state)


@then("the extensions map and its settings are deeply preserved")
def capabilities_extensions_are_preserved(
    extension_namespace_state: ExtensionNamespaceState,
) -> None:
    state = extension_namespace_state
    assert state.raw_error is None
    assert state.typed_error is None
    assert state.result == state.original
    dumped = state.typed_outcome.model_dump(mode="json", by_alias=True, exclude_none=True)
    assert dumped["capabilities"]["extensions"] == state.result["capabilities"]["extensions"]


@then("the outer extensions field is not treated as a free-form extension key")
def extensions_field_uses_declared_capability_rule(
    extension_namespace_state: ExtensionNamespaceState,
) -> None:
    extension_keys = extension_namespace_state.result["capabilities"]["extensions"]
    assert all(is_extension_key(key) for key in extension_keys)
    assert not any(is_free_form_extension_key(key) for key in extension_keys if "mcp" in key)
    assert not is_free_form_extension_key("extensions")


@given("the shared namespace and raw protocol modules")
def shared_namespace_and_raw_modules() -> None:
    for relative in (
        "src/ars/domains/mcp/protocol/_naming.py",
        "src/ars/domains/mcp/protocol/raw_content.py",
        "src/ars/domains/mcp/protocol/raw_results.py",
    ):
        assert (ROOT / relative).is_file()


@when("they are imported in an isolated Python process")
def import_raw_modules_isolated(extension_namespace_state: ExtensionNamespaceState) -> None:
    script = r"""
import sys

from ars.domains.mcp.protocol._naming import is_free_form_extension_key
from ars.domains.mcp.protocol.raw_content import validate_server_capabilities
from ars.domains.mcp.protocol.raw_results import classify_result

assert is_free_form_extension_key("com.example.vendor/name")
assert not is_free_form_extension_key("io.modelcontextprotocol/future")
validate_server_capabilities({"extensions": {"io.modelcontextprotocol/tasks": {}}})
classify_result(
    {"resultType": "complete", "content": [], "com.example.vendor/name": {}},
    method="tools/call",
)
assert not any(name == "pydantic" or name.startswith("pydantic.") for name in sys.modules)
assert not any(name.startswith("ars.domains.mcp.protocol.generated") for name in sys.modules)
print("raw namespace validation is independent")
"""
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(ROOT / "src")
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    extension_namespace_state.completed = subprocess.run(
        [sys.executable, "-c", script],
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )


@then("neither Pydantic nor a generated MCP model is loaded")
def raw_modules_have_no_generated_dependency(
    extension_namespace_state: ExtensionNamespaceState,
) -> None:
    completed = extension_namespace_state.completed
    assert completed is not None
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == "raw namespace validation is independent"
