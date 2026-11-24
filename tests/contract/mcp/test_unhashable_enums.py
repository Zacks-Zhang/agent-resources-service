from __future__ import annotations

from typing import Any

import pytest
from raw_vectors import request_vector, result_vector

from ars.domains.mcp.protocol.raw_headers import RawProtocolError
from ars.domains.mcp.protocol.raw_results import classify_result as classify_raw_result
from ars.domains.mcp.protocol.raw_results import validate_content_block
from ars.domains.mcp.protocol.typed import classify_result as classify_typed_result
from ars.domains.mcp.protocol.typed import parse_content_block as parse_typed_content_block

INVALID_RESULT_CODE = -32603


def _raw_error(operation: Any) -> RawProtocolError:
    with pytest.raises(RawProtocolError) as caught:
        operation()
    assert caught.value.code == INVALID_RESULT_CODE
    assert caught.value.identity == "InvalidResult"
    return caught.value


def _sampling_value(
    params: dict[str, Any], content: dict[str, Any] | None = None
) -> dict[str, Any]:
    message = {
        "role": "user",
        "content": content or {"type": "text", "text": "hello"},
    }
    request = {
        "method": "sampling/createMessage",
        "params": {"messages": [message], "maxTokens": 10, **params},
    }
    return {"resultType": "input_required", "inputRequests": {"sample": request}}


def _elicitation_value(schema: dict[str, Any]) -> dict[str, Any]:
    request = {
        "method": "elicitation/create",
        "params": {
            "message": "Complete the form",
            "requestedSchema": {
                "type": "object",
                "properties": {"field": schema},
            },
        },
    }
    return {"resultType": "input_required", "inputRequests": {"form": request}}


def test_unhashable_audience_entry_is_invalid_result() -> None:
    content = {"type": "text", "text": "hello", "annotations": {"audience": [{}]}}
    _raw_error(lambda: validate_content_block(content))
    with pytest.raises(ValueError):
        parse_typed_content_block(content)


def test_unhashable_icon_theme_is_invalid_result() -> None:
    content = {
        "type": "resource_link",
        "name": "file",
        "uri": "file:///tmp/file",
        "icons": [{"src": "https://example.com/icon.png", "theme": {}}],
    }
    _raw_error(lambda: validate_content_block(content))
    with pytest.raises(ValueError):
        parse_typed_content_block(content)


def test_unhashable_primitive_schema_kind_is_invalid_result() -> None:
    value = _elicitation_value({"type": {}})
    _raw_error(lambda: classify_raw_result(value, method="tools/call"))
    with pytest.raises(ValueError):
        classify_typed_result(value)


def test_unhashable_sampling_content_kind_is_invalid_result() -> None:
    value = _sampling_value({}, {"type": {}})
    _raw_error(lambda: classify_raw_result(value, method="tools/call"))
    with pytest.raises(ValueError):
        classify_typed_result(value)


def test_unhashable_include_context_is_invalid_result() -> None:
    value = _sampling_value({"includeContext": {}})
    _raw_error(lambda: classify_raw_result(value, method="tools/call"))
    with pytest.raises(ValueError):
        classify_typed_result(value)


def test_unhashable_tool_choice_mode_is_invalid_result() -> None:
    value = _sampling_value({"toolChoice": {"mode": {}}})
    _raw_error(lambda: classify_raw_result(value, method="tools/call"))
    with pytest.raises(ValueError):
        classify_typed_result(value)


def test_unhashable_cache_scope_is_invalid_result() -> None:
    result = result_vector("discover_complete")["value"]
    result["cacheScope"] = {}
    _raw_error(
        lambda: classify_raw_result(
            result, method="server/discover", request=request_vector("discover")[0]
        )
    )
    with pytest.raises(ValueError):
        classify_typed_result(result)


def test_unhashable_public_method_is_invalid_result() -> None:
    value = result_vector("call_complete")["value"]
    bad_method: Any = {}
    error = _raw_error(lambda: classify_raw_result(value, method=bad_method))
    assert error.data == {"field": "method"}


@pytest.mark.parametrize(
    ("kind", "value", "typed_validator"),
    [
        (
            "icon_theme",
            {
                "type": "resource_link",
                "name": "file",
                "uri": "file:///tmp/file",
                "icons": [{"src": "https://example.com/icon.png", "theme": None}],
            },
            parse_typed_content_block,
        ),
        (
            "format",
            _elicitation_value({"type": "string", "format": None}),
            classify_typed_result,
        ),
        (
            "include_context",
            _sampling_value({"includeContext": None}),
            classify_typed_result,
        ),
        (
            "tool_choice",
            _sampling_value({"toolChoice": {"mode": None}}),
            classify_typed_result,
        ),
    ],
)
def test_explicit_null_optional_enum_is_rejected(
    kind: str, value: Any, typed_validator: Any
) -> None:
    if kind == "icon_theme":
        _raw_error(lambda: validate_content_block(value))
    else:
        _raw_error(lambda: classify_raw_result(value, method="tools/call"))
    with pytest.raises(ValueError):
        typed_validator(value)


def test_legal_and_absent_optional_enums_remain_accepted() -> None:
    icon = {
        "type": "resource_link",
        "name": "file",
        "uri": "file:///tmp/file",
        "icons": [{"src": "https://example.com/icon.png", "theme": "light"}],
    }
    assert validate_content_block(icon) == "resource_link"
    assert parse_typed_content_block(icon).type == "resource_link"

    for value in (
        _elicitation_value({"type": "string"}),
        _elicitation_value({"type": "string", "format": "email"}),
        _sampling_value({}),
        _sampling_value({"includeContext": "none", "toolChoice": {"mode": "auto"}}),
    ):
        classify_raw_result(value, method="tools/call")
        classify_typed_result(value)
