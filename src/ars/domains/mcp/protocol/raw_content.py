"""Strict stdlib validation for nested MCP content and MRTR input requests."""

from __future__ import annotations

import math
from collections.abc import Mapping
from typing import Any

from ._naming import is_extension_key
from .raw_headers import RawProtocolError


def _invalid(message: str, *, field: str | None = None) -> RawProtocolError:
    data = {"field": field} if field is not None else None
    return RawProtocolError(-32603, message, identity="InvalidResult", data=data)


def _object(value: Any, message: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise _invalid(message)
    return value


def _check_keys(value: Mapping[str, Any], fields: frozenset[str]) -> None:
    for key in value:
        if key not in fields:
            raise _invalid(f"unknown core field: {key}", field=key)


def _required(value: Mapping[str, Any], field: str, expected: type) -> Any:
    item = value.get(field)
    if not isinstance(item, expected) or expected is int and isinstance(item, bool):
        raise _invalid(f"required {field}", field=field)
    return item


def _optional(value: Mapping[str, Any], field: str, expected: type = str) -> None:
    if field in value:
        _required(value, field, expected)


def _enum(value: Any, field: str, allowed: frozenset[str], message: str) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise _invalid(message, field=field)
    return value


def _optional_enum(
    value: Mapping[str, Any], field: str, allowed: frozenset[str], message: str
) -> None:
    if field in value:
        _enum(value[field], field, allowed, message)


def _fields(value: str) -> frozenset[str]:
    return frozenset(value.split())


def _list(value: Any, field: str) -> list[Any]:
    if not isinstance(value, list):
        raise _invalid(f"{field} must be an array", field=field)
    return value


def _string_list(value: Any, field: str) -> None:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise _invalid(f"{field} must be an array of strings", field=field)


def _number(value: Any, field: str, minimum: float = 0, maximum: float = 1) -> None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise _invalid(f"{field} must be a number", field=field)
    if not minimum <= value <= maximum:
        raise _invalid(f"{field} is outside {minimum}..{maximum}", field=field)


def validate_annotations(value: Any) -> None:
    """Validate the core Annotations object without dropping vendor metadata elsewhere."""

    annotations = _object(value, "annotations must be an object")
    _check_keys(annotations, _fields("audience priority lastModified"))
    if "audience" in annotations:
        audience = _required(annotations, "audience", list)
        for role in audience:
            _enum(role, "audience", _fields("user assistant"), "unknown audience role")
    if "priority" in annotations:
        _number(annotations["priority"], "priority")
    _optional(annotations, "lastModified")


def validate_icons(value: Any) -> None:
    if not isinstance(value, list):
        raise _invalid("icons must be an array", field="icons")
    for icon_value in value:
        icon = _object(icon_value, "icon must be an object")
        _check_keys(icon, _fields("src mimeType sizes theme"))
        _required(icon, "src", str)
        _optional(icon, "mimeType")
        if "sizes" in icon:
            _string_list(icon["sizes"], "sizes")
        _optional_enum(icon, "theme", _fields("light dark"), "unknown icon theme")


def _resource_contents(content: Mapping[str, Any]) -> None:
    validate_resource_contents(_required(content, "resource", Mapping))


def validate_resource_contents(resource: Any) -> None:
    """Validate one TextResourceContents or BlobResourceContents value."""

    resource = _object(resource, "resource contents must be an object")
    _check_keys(resource, _fields("uri mimeType text blob _meta"))
    _required(resource, "uri", str)
    _optional(resource, "mimeType")
    _optional(resource, "_meta", Mapping)
    if ("text" in resource) == ("blob" in resource):
        raise _invalid("resource must contain exactly one of text or blob", field="resource")
    _required(resource, "text" if "text" in resource else "blob", str)


def validate_json_value(value: Any) -> None:
    """Reject Python values that have no valid JSON representation."""

    if value is None or isinstance(value, str | bool | int):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise _invalid("JSON numbers must be finite")
        return
    if isinstance(value, list):
        for item in value:
            validate_json_value(item)
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise _invalid("JSON object keys must be strings")
            validate_json_value(item)
        return
    raise _invalid(f"value is not JSON-compatible: {type(value).__name__}")


def _capability_flags(value: Any, fields: str) -> None:
    capability = _object(value, "capability must be an object")
    _check_keys(capability, _fields(fields))
    for field in _fields(fields):
        _optional(capability, field, bool)


def validate_server_capabilities(value: Any) -> None:
    """Validate all seven frozen ServerCapabilities members and nested settings."""

    capabilities = _object(value, "capabilities must be an object")
    _check_keys(
        capabilities,
        _fields("completions experimental extensions logging prompts resources tools"),
    )
    _optional(capabilities, "logging", Mapping)
    _optional(capabilities, "completions", Mapping)
    if "experimental" in capabilities:
        experimental = _required(capabilities, "experimental", Mapping)
        for setting in experimental.values():
            _object(setting, "experimental capability must be an object")
    for name, fields in (
        ("prompts", "listChanged"),
        ("resources", "listChanged subscribe"),
        ("tools", "listChanged"),
    ):
        if name in capabilities:
            _capability_flags(capabilities[name], fields)
    if "extensions" in capabilities:
        extensions = _required(capabilities, "extensions", Mapping)
        for name, settings in extensions.items():
            if not is_extension_key(name):
                raise _invalid(f"invalid extension identifier: {name}", field="extensions")
            validate_json_value(settings)
            _object(settings, "extension settings must be an object")


def validate_error(value: Any) -> None:
    """Validate the JSON-RPC error shape embedded in a failed task."""

    error = _object(value, "error must be an object")
    _check_keys(error, _fields("code message data"))
    _required(error, "code", int)
    _required(error, "message", str)
    if "data" in error:
        validate_json_value(error["data"])


_CONTENT_FIELDS = {
    "text": _fields("type text annotations _meta"),
    "image": _fields("type data mimeType annotations _meta"),
    "audio": _fields("type data mimeType annotations _meta"),
    "resource_link": _fields(
        "type name uri title description mimeType size icons annotations _meta"
    ),
    "resource": _fields("type resource annotations _meta"),
}


def validate_content_block(value: Any) -> str:
    """Validate a ContentBlock by its discriminator and all nested core fields."""

    content = _object(value, "content block must be an object")
    kind = content.get("type")
    if not isinstance(kind, str):
        raise _invalid("required content type", field="type")
    if kind not in _CONTENT_FIELDS:
        raise _invalid(f"unknown content type: {kind}", field="type")
    _check_keys(content, _CONTENT_FIELDS[kind])
    _optional(content, "_meta", Mapping)
    if "annotations" in content:
        validate_annotations(content["annotations"])
    if kind == "resource":
        _resource_contents(content)
        return kind
    required_fields = {
        "text": ("text",),
        "image": ("data", "mimeType"),
        "audio": ("data", "mimeType"),
        "resource_link": ("name", "uri"),
    }
    for field in required_fields[kind]:
        _required(content, field, str)
    if kind == "resource_link":
        _validate_resource_link(content)
    return kind


def _validate_resource_link(content: Mapping[str, Any]) -> None:
    for field in ("title", "description", "mimeType"):
        _optional(content, field)
    _optional(content, "size", int)
    if "icons" in content:
        validate_icons(content["icons"])
