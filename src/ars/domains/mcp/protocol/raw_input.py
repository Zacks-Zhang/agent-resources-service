"""Strict stdlib validation for MRTR InputRequest params and nested schemas."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .raw_content import (
    _check_keys,
    _enum,
    _fields,
    _invalid,
    _list,
    _number,
    _object,
    _optional,
    _optional_enum,
    _required,
    _string_list,
    validate_content_block,
    validate_icons,
)


def _schema_text(schema: Mapping[str, Any]) -> None:
    _optional(schema, "title")
    _optional(schema, "description")


def _titled_options(value: Any, field: str) -> None:
    if not isinstance(value, list):
        raise _invalid(f"{field} must be an array", field=field)
    for option_value in value:
        option = _object(option_value, "enum option must be an object")
        _check_keys(option, _fields("const title"))
        _required(option, "const", str)
        _required(option, "title", str)


def _string_schema(schema: Mapping[str, Any]) -> None:
    _schema_text(schema)
    if "oneOf" in schema:
        _check_keys(schema, _fields("type title description oneOf default"))
        _titled_options(schema["oneOf"], "oneOf")
        _optional(schema, "default")
    elif "enum" in schema:
        _check_keys(schema, _fields("type title description enum enumNames default"))
        _string_list(schema["enum"], "enum")
        if "enumNames" in schema:
            _string_list(schema["enumNames"], "enumNames")
        _optional(schema, "default")
    else:
        _check_keys(schema, _fields("type title description minLength maxLength format default"))
        _optional(schema, "minLength", int)
        _optional(schema, "maxLength", int)
        _optional(schema, "default")
        _optional_enum(
            schema,
            "format",
            _fields("email uri date date-time"),
            "unknown string schema format",
        )


def _multi_select_schema(schema: Mapping[str, Any]) -> None:
    _check_keys(schema, _fields("type title description minItems maxItems items default"))
    _schema_text(schema)
    _optional(schema, "minItems", int)
    _optional(schema, "maxItems", int)
    items = _required(schema, "items", Mapping)
    if "anyOf" in items:
        _check_keys(items, _fields("anyOf"))
        _titled_options(items["anyOf"], "anyOf")
    else:
        _check_keys(items, _fields("type enum"))
        if items.get("type") != "string":
            raise _invalid("multi-select items.type must be string", field="items")
        _string_list(_required(items, "enum", list), "enum")
    if "default" in schema:
        _string_list(schema["default"], "default")


def _primitive_schema(value: Any) -> None:
    schema = _object(value, "primitive schema must be an object")
    kind = schema.get("type")
    if not isinstance(kind, str):
        raise _invalid(f"unknown primitive schema type: {kind}", field="type")
    if kind == "string":
        _string_schema(schema)
    elif kind == "array":
        _multi_select_schema(schema)
    elif kind in {"number", "integer"}:
        _check_keys(schema, _fields("type title description minimum maximum default"))
        _schema_text(schema)
        for field in ("minimum", "maximum", "default"):
            if field in schema:
                _number(schema[field], field, float("-inf"), float("inf"))
    elif kind == "boolean":
        _check_keys(schema, _fields("type title description default"))
        _schema_text(schema)
        _optional(schema, "default", bool)
    else:
        raise _invalid(f"unknown primitive schema type: {kind}", field="type")


def _validate_roots_request(request: Mapping[str, Any]) -> None:
    if "params" not in request:
        return
    params = _required(request, "params", Mapping)
    _check_keys(params, _fields("_meta"))
    _optional(params, "_meta", Mapping)


def _validate_elicit_request(request: Mapping[str, Any]) -> None:
    params = _required(request, "params", Mapping)
    _required(params, "message", str)
    mode = params.get("mode", "form")
    if mode == "url":
        _check_keys(params, _fields("mode message url"))
        _required(params, "url", str)
        return
    if mode != "form":
        raise _invalid(f"unknown elicitation mode: {mode}", field="mode")
    _check_keys(params, _fields("mode message requestedSchema"))
    schema = _required(params, "requestedSchema", Mapping)
    _check_keys(schema, _fields("$schema type properties required"))
    _optional(schema, "$schema")
    if schema.get("type") != "object":
        raise _invalid("requestedSchema.type must be object", field="requestedSchema")
    properties = _required(schema, "properties", Mapping)
    for definition in properties.values():
        _primitive_schema(definition)
    if "required" in schema:
        _string_list(schema["required"], "required")


def _validate_tool_annotations(value: Any) -> None:
    annotations = _object(value, "tool annotations must be an object")
    _check_keys(
        annotations,
        _fields("title readOnlyHint destructiveHint idempotentHint openWorldHint"),
    )
    _optional(annotations, "title")
    for field in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"):
        _optional(annotations, field, bool)


def _validate_tool(value: Any) -> None:
    tool = _object(value, "sampling tool must be an object")
    _check_keys(
        tool,
        _fields("name title description inputSchema outputSchema annotations icons _meta"),
    )
    _required(tool, "name", str)
    _optional(tool, "title")
    _optional(tool, "description")
    input_schema = _required(tool, "inputSchema", Mapping)
    if input_schema.get("type") != "object":
        raise _invalid("tool inputSchema.type must be object", field="inputSchema")
    _optional(tool, "outputSchema", Mapping)
    _optional(tool, "_meta", Mapping)
    if "annotations" in tool:
        _validate_tool_annotations(tool["annotations"])
    if "icons" in tool:
        validate_icons(tool["icons"])


def _validate_model_preferences(value: Any) -> None:
    preferences = _object(value, "modelPreferences must be an object")
    _check_keys(preferences, _fields("hints costPriority speedPriority intelligencePriority"))
    for hint_value in _list(preferences.get("hints", []), "hints"):
        hint = _object(hint_value, "model hint must be an object")
        _check_keys(hint, _fields("name"))
        _optional(hint, "name")
    for field in ("costPriority", "speedPriority", "intelligencePriority"):
        if field in preferences:
            _number(preferences[field], field)


def _validate_sampling_content(value: Any) -> None:
    content = _object(value, "sampling content must be an object")
    kind = content.get("type")
    _enum(
        kind,
        "type",
        _fields("text image audio tool_use tool_result"),
        f"unknown sampling content type: {kind}",
    )
    if kind in {"text", "image", "audio"}:
        validate_content_block(content)
        return
    if kind == "tool_use":
        _check_keys(content, _fields("type id name input _meta"))
        _required(content, "id", str)
        _required(content, "name", str)
        _required(content, "input", Mapping)
    else:
        _check_keys(content, _fields("type toolUseId content structuredContent isError _meta"))
        _required(content, "toolUseId", str)
        for block in _required(content, "content", list):
            validate_content_block(block)
        _optional(content, "isError", bool)
    _optional(content, "_meta", Mapping)


def _validate_sampling_request(request: Mapping[str, Any]) -> None:
    params = _required(request, "params", Mapping)
    _check_keys(
        params,
        _fields(
            "messages modelPreferences systemPrompt includeContext temperature maxTokens "
            "stopSequences metadata tools toolChoice"
        ),
    )
    _required(params, "maxTokens", int)
    for message_value in _required(params, "messages", list):
        message = _object(message_value, "sampling message must be an object")
        _check_keys(message, _fields("role content _meta"))
        _enum(
            message.get("role"),
            "role",
            _fields("user assistant"),
            "unknown sampling role",
        )
        _optional(message, "_meta", Mapping)
        content = message.get("content")
        for block in content if isinstance(content, list) else [content]:
            _validate_sampling_content(block)
    _validate_sampling_options(params)


def _validate_sampling_options(params: Mapping[str, Any]) -> None:
    _optional(params, "systemPrompt")
    _optional_enum(
        params,
        "includeContext",
        _fields("none thisServer allServers"),
        "unknown includeContext",
    )
    if "temperature" in params:
        _number(params["temperature"], "temperature", float("-inf"), float("inf"))
    if "stopSequences" in params:
        _string_list(params["stopSequences"], "stopSequences")
    _optional(params, "metadata", Mapping)
    if "modelPreferences" in params:
        _validate_model_preferences(params["modelPreferences"])
    if "toolChoice" in params:
        choice = _required(params, "toolChoice", Mapping)
        _check_keys(choice, _fields("mode"))
        _optional_enum(choice, "mode", _fields("auto required none"), "unknown toolChoice.mode")
    for tool in _list(params.get("tools", []), "tools"):
        _validate_tool(tool)


def validate_input_requests(value: Any) -> None:
    """Validate every server-initiated InputRequest in an MRTR object map."""

    requests = _object(value, "inputRequests must be an object")
    for key, request_value in requests.items():
        if not isinstance(key, str):
            raise _invalid("inputRequest keys must be strings", field="inputRequests")
        request = _object(request_value, "InputRequest must be an object")
        _check_keys(request, _fields("method params"))
        method = request.get("method")
        if method == "elicitation/create":
            _validate_elicit_request(request)
        elif method == "sampling/createMessage":
            _validate_sampling_request(request)
        elif method == "roots/list":
            _validate_roots_request(request)
        else:
            raise _invalid(f"unknown InputRequest method: {method}", field="method")
