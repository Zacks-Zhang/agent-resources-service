from __future__ import annotations

import os
import subprocess
import sys
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest
from raw_vectors import request_vector, result_vector

from ars.domains.mcp.protocol._naming import (
    is_extension_key,
    is_free_form_extension_key,
)
from ars.domains.mcp.protocol.raw_headers import RawProtocolError
from ars.domains.mcp.protocol.raw_results import classify_result as classify_raw_result
from ars.domains.mcp.protocol.typed import classify_result as classify_typed_result

ROOT = Path(__file__).resolve().parents[3]
INVALID_RESULT = (-32603, "InvalidResult")


def _request_for(method: str) -> dict[str, Any] | None:
    if method == "tools/call":
        return request_vector("tools_call")[0]
    if method == "server/discover":
        return request_vector("discover")[0]
    if method == "tasks/get":
        return request_vector("tasks_get")[0]
    return None


def _assert_raw_and_typed_reject(
    value: dict[str, Any], method: str, *, request_name: str | None = None
) -> None:
    request = request_vector(request_name)[0] if request_name else _request_for(method)
    with pytest.raises(RawProtocolError) as raw_error:
        classify_raw_result(value, method=method, request=request)
    assert (raw_error.value.code, raw_error.value.identity) == INVALID_RESULT
    with pytest.raises(ValueError):
        classify_typed_result(value)


@pytest.mark.parametrize(
    "key",
    [
        "com.example.vendor/name",
        "com.example.mcp/name",
        "com.example.vendor/a",
        "com.example.vendor/a.b-c_d",
    ],
)
def test_free_form_extension_rule_accepts_unreserved_reverse_domain_keys(key: str) -> None:
    assert is_extension_key(key)
    assert is_free_form_extension_key(key)


@pytest.mark.parametrize(
    "key",
    [
        "io.modelcontextprotocol/future",
        "dev.mcp/future",
        "org.modelcontextprotocol.api/future",
        "com.mcp.tools/future",
    ],
)
def test_capability_rule_accepts_reserved_identifiers_but_free_form_rule_does_not(
    key: str,
) -> None:
    assert is_extension_key(key)
    assert not is_free_form_extension_key(key)


@pytest.mark.parametrize(
    "key",
    [
        "example/name",
        "/name",
        "com.example.vendor/",
        "com.example.vendor/-name",
        "com.example.vendor/name-",
        "com..example.vendor/name",
        "com.example.vendor/a/b",
    ],
)
def test_shared_rule_rejects_malformed_extension_keys(key: str) -> None:
    assert not is_extension_key(key)
    assert not is_free_form_extension_key(key)


def test_legal_free_form_extension_is_deeply_preserved_by_raw_and_typed_results() -> None:
    result = result_vector("call_complete")["value"]
    extension = {"values": [1, None, True], "nested": {"score": 1.5}}
    meta_extension = {"trace": ["one", {"ok": False}], "count": 2}
    result["com.example.vendor/name"] = extension
    result.setdefault("_meta", {})["com.example.vendor/meta"] = meta_extension
    original = deepcopy(result)

    classify_raw_result(result, method="tools/call", request=_request_for("tools/call"))
    typed = classify_typed_result(result)
    dumped = typed.model_dump(mode="json", by_alias=True, exclude_none=True)

    assert result == original
    assert dumped["com.example.vendor/name"] == extension
    assert dumped["_meta"]["com.example.vendor/meta"] == meta_extension


@pytest.mark.parametrize(
    ("vector", "method"),
    [
        ("call_complete", "tools/call"),
        ("discover_complete", "server/discover"),
        ("input_required", "tools/call"),
        ("create_task", "tools/call"),
        ("get_task", "tasks/get"),
    ],
)
@pytest.mark.parametrize(
    "key",
    [
        "io.modelcontextprotocol/future",
        "dev.mcp/future",
        "org.modelcontextprotocol.api/future",
        "com.mcp.tools/future",
    ],
)
def test_reserved_namespaces_fail_closed_in_every_result_shape(
    vector: str, method: str, key: str
) -> None:
    value = result_vector(vector)["value"]
    value[key] = {"must": "not be accepted"}
    request_name = "tools_call_tasks" if vector == "create_task" else None
    _assert_raw_and_typed_reject(value, method, request_name=request_name)


@pytest.mark.parametrize(
    "key",
    [
        "com.example.vendor/",
        "com.example.vendor/-name",
        "example/name",
        "com..example.vendor/name",
        "com.example.vendor/a/b",
    ],
)
def test_malformed_free_form_keys_fail_closed_in_raw_and_typed_results(key: str) -> None:
    value = result_vector("call_complete")["value"]
    value[key] = {"must": "not be accepted"}
    _assert_raw_and_typed_reject(value, "tools/call")


def test_declared_capability_extensions_allow_official_reserved_identifiers() -> None:
    value = result_vector("discover_complete")["value"]
    extensions = {
        "io.modelcontextprotocol/tasks": {},
        "io.modelcontextprotocol/oauth-client-credentials": {
            "profiles": ["confidential"],
            "nested": {"enabled": True},
        },
        "com.example.vendor/extension": {"enabled": True},
    }
    value["capabilities"]["extensions"] = extensions
    original = deepcopy(value)

    classify_raw_result(
        value,
        method="server/discover",
        request=_request_for("server/discover"),
    )
    typed = classify_typed_result(value)
    dumped = typed.model_dump(mode="json", by_alias=True, exclude_none=True)

    assert value == original
    assert dumped["capabilities"]["extensions"] == extensions


def test_raw_namespace_and_result_modules_do_not_load_generated_models_or_pydantic() -> None:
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
    completed = subprocess.run(
        [sys.executable, "-c", script],
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == "raw namespace validation is independent"
