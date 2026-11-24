from __future__ import annotations

import json
from copy import deepcopy
from dataclasses import dataclass
from typing import Any

import pytest
from pydantic import ValidationError
from pytest_bdd import given, parsers, then, when

from ars.domains.mcp.protocol import classify_result, core, parse_content_block


@dataclass
class TypedState:
    document: Any = None
    original: Any = None
    model: Any = None
    dumped: Any = None
    error: Exception | None = None


@pytest.fixture
def typed_state() -> TypedState:
    return TypedState()


def _valid_tool() -> dict[str, Any]:
    return {
        "name": "search",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
            "additionalProperties": False,
        },
    }


def _validate(typed_state: TypedState, operation: Any) -> None:
    typed_state.model = None
    typed_state.error = None
    try:
        typed_state.model = operation()
    except (ValidationError, ValueError) as error:
        typed_state.error = error


@given("Pydantic v2 models generated from the frozen 2026-07-28 schemas")
def generated_models_are_strict() -> None:
    assert core.Tool.model_config["strict"] is True
    assert core.Tool.model_config["extra"] == "forbid"


@given("the following Tool JSON")
def tool_json(typed_state: TypedState, docstring: str) -> None:
    typed_state.document = json.loads(docstring)
    typed_state.original = deepcopy(typed_state.document)


@given("a valid Tool JSON document")
def valid_tool_document(typed_state: TypedState) -> None:
    typed_state.document = _valid_tool()
    typed_state.original = deepcopy(typed_state.document)


@when("the JSON is validated as a generated Tool")
def validate_tool(typed_state: TypedState) -> None:
    _validate(typed_state, lambda: core.Tool.model_validate(typed_state.document))


@then("validation succeeds")
def validation_succeeds(typed_state: TypedState) -> None:
    assert typed_state.error is None
    assert isinstance(typed_state.model, core.Tool)


@then(parsers.parse('the validated name is the string "{name}"'))
def validated_name(typed_state: TypedState, name: str) -> None:
    assert type(typed_state.model.name) is str
    assert typed_state.model.name == name


@then("the input schema retains its original JSON constraints")
def input_schema_preserved(typed_state: TypedState) -> None:
    dumped = typed_state.model.model_dump(mode="json", by_alias=True, exclude_none=True)
    assert dumped["inputSchema"] == typed_state.original["inputSchema"]


@when(parsers.parse('the core mutation "{mutation}" is applied'))
def mutate_tool(typed_state: TypedState, mutation: str) -> None:
    if mutation == "remove the required name":
        del typed_state.document["name"]
    elif mutation == "set name to the number 7":
        typed_state.document["name"] = 7
    elif mutation == "set inputSchema to an empty list":
        typed_state.document["inputSchema"] = []
    elif mutation == "add the core field vendorNote":
        typed_state.document["vendorNote"] = True
    else:
        raise AssertionError(f"unknown mutation: {mutation}")


@then(parsers.parse('validation fails at "{location}"'))
def validation_fails_at(typed_state: TypedState, location: str) -> None:
    assert isinstance(typed_state.error, ValidationError)
    assert any(location in error["loc"] for error in typed_state.error.errors())


@then("no default or scalar coercion makes the document valid")
def no_coercion(typed_state: TypedState) -> None:
    assert typed_state.model is None
    assert typed_state.document != typed_state.original


@given("a valid Tool JSON document with the following _meta value")
def tool_with_meta(typed_state: TypedState, docstring: str) -> None:
    valid_tool_document(typed_state)
    typed_state.document["_meta"] = json.loads(docstring)
    typed_state.original = deepcopy(typed_state.document)


@when("the Tool is validated and serialized back to JSON-compatible data")
def round_trip_tool(typed_state: TypedState) -> None:
    typed_state.model = core.Tool.model_validate(typed_state.document)
    typed_state.dumped = typed_state.model.model_dump(mode="json", by_alias=True, exclude_none=True)


@then(parsers.parse('the _meta key "{key}" is deeply equal to its original JSON value'))
def meta_value_preserved(typed_state: TypedState, key: str) -> None:
    assert typed_state.dumped["_meta"][key] == typed_state.original["_meta"][key]


@given("a complete CallToolResult JSON document with content and the following extension")
def result_with_extension(typed_state: TypedState, docstring: str) -> None:
    typed_state.document = {
        "resultType": "complete",
        "content": [{"type": "text", "text": "ok"}],
        "isError": False,
        **json.loads(docstring),
    }
    typed_state.original = deepcopy(typed_state.document)


@when("the result is validated and serialized back to JSON-compatible data")
def round_trip_result(typed_state: TypedState) -> None:
    typed_state.model = classify_result(typed_state.document)
    typed_state.dumped = typed_state.model.model_dump(mode="json", by_alias=True, exclude_none=True)


@then(parsers.parse('the extension key "{key}" is deeply equal to its original JSON value'))
def extension_value_preserved(typed_state: TypedState, key: str) -> None:
    assert typed_state.dumped[key] == typed_state.original[key]


@then("all complete result core fields remain present")
def complete_result_fields_present(typed_state: TypedState) -> None:
    assert typed_state.dumped["resultType"] == "complete"
    assert typed_state.dumped["content"] == typed_state.original["content"]
    assert typed_state.dumped["isError"] is False


@given(parsers.parse('a JSON-RPC response whose result has resultType "{kind}"'))
def response_with_result_type(typed_state: TypedState, kind: str) -> None:
    typed_state.document = {"jsonrpc": "2.0", "id": 1, "result": {"resultType": kind}}


@when("the response is classified with the generated result variants")
def classify_response(typed_state: TypedState) -> None:
    _validate(typed_state, lambda: classify_result(typed_state.document["result"]))


@then("result classification fails with an unknown resultType error")
def unknown_result_type(typed_state: TypedState) -> None:
    assert isinstance(typed_state.error, ValueError)
    assert "unknown resultType" in str(typed_state.error)


@then("the response is not returned as complete, input_required, or task success")
def unknown_result_not_success(typed_state: TypedState) -> None:
    assert typed_state.model is None


@given("the following content block JSON")
def content_block_json(typed_state: TypedState, docstring: str) -> None:
    typed_state.document = json.loads(docstring)


@when("the JSON is validated as a generated ContentBlock")
def validate_content_block(typed_state: TypedState) -> None:
    _validate(typed_state, lambda: parse_content_block(typed_state.document))


@then("validation fails with an unknown content type error")
def unknown_content_type(typed_state: TypedState) -> None:
    assert isinstance(typed_state.error, ValueError)
    assert "unknown content type" in str(typed_state.error)


@then("the content block is not coerced to TextContent")
def not_text_content(typed_state: TypedState) -> None:
    assert typed_state.model is None


@given(parsers.parse('a CallToolResult JSON document with resultType "{kind}" and isError true'))
def tool_error_result(typed_state: TypedState, kind: str) -> None:
    typed_state.document = {
        "resultType": kind,
        "content": [{"type": "text", "text": "tool error"}],
        "isError": True,
    }


@when("the result is validated and classified")
def classify_tool_result(typed_state: TypedState) -> None:
    _validate(typed_state, lambda: classify_result(typed_state.document))


@then("classification returns a complete CallToolResult")
def complete_tool_result(typed_state: TypedState) -> None:
    assert typed_state.error is None
    assert isinstance(typed_state.model, core.CallToolResult)
    assert typed_state.model.result_type == "complete"


@then("isError remains true")
def tool_error_preserved(typed_state: TypedState) -> None:
    assert typed_state.model.is_error is True


@then("no JSON-RPC protocol error is synthesized")
def no_protocol_error(typed_state: TypedState) -> None:
    assert typed_state.error is None
    assert not isinstance(typed_state.model, core.JSONRPCErrorResponse)
