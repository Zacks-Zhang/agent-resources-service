"""Stateless MCP 2026-07-28 raw request and HTTP header validation."""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date
from email.message import Message
from typing import Any

PROTOCOL_VERSION = "2026-07-28"
PROTOCOL_VERSION_META = "io.modelcontextprotocol/protocolVersion"
CLIENT_CAPABILITIES_META = "io.modelcontextprotocol/clientCapabilities"
TASKS_EXTENSION = "io.modelcontextprotocol/tasks"
HEADER_MISMATCH = -32020
MISSING_REQUIRED_CLIENT_CAPABILITY = -32021

_MODERN_METHODS = frozenset(
    {
        "server/discover",
        "tools/list",
        "tools/call",
        "resources/list",
        "resources/templates/list",
        "resources/read",
        "subscriptions/listen",
        "prompts/list",
        "prompts/get",
        "completion/complete",
        "tasks/get",
        "tasks/update",
        "tasks/cancel",
    }
)
_TASK_METHODS = frozenset({"tasks/get", "tasks/update", "tasks/cancel"})
_NAME_FIELDS = {
    "tools/call": "name",
    "resources/read": "uri",
    "prompts/get": "name",
    "tasks/get": "taskId",
    "tasks/update": "taskId",
    "tasks/cancel": "taskId",
}
_VERSION_PATTERN = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")
_SENTINEL_PREFIX = "=?base64?"
_SENTINEL_SUFFIX = "?="
_ACCEPT_MEDIA_TYPES = frozenset({"application/json", "text/event-stream"})
_QVALUE_PATTERN = re.compile(r"(?:0(?:\.[0-9]{0,3})?|1(?:\.0{0,3})?)\Z")
_TOKEN = r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+"
_VALUE = rf'(?:{_TOKEN}|"(?:[\t !#-\[\]-~]|\\[\t !-~])*")'
_OWS = r"[ \t]*"
_ACCEPT_MEMBER_PATTERN = (
    rf"{_OWS}(?:{_TOKEN}/{_TOKEN})(?:{_OWS};{_OWS}{_TOKEN}{_OWS}={_OWS}{_VALUE})*{_OWS}"
)
_ACCEPT_HEADER_PATTERN = re.compile(rf"{_ACCEPT_MEMBER_PATTERN}(?:,{_ACCEPT_MEMBER_PATTERN})*\Z")
_QUOTED_PARAMETER_PATTERN = re.compile(r'"(?:\\[\t !-~]|[\t !#-\[\]-~])*"')
_ACCEPT_Q_PATTERN = re.compile(rf";{_OWS}q{_OWS}={_OWS}([^; \t]+)", re.IGNORECASE)


class RawProtocolError(ValueError):
    """A raw protocol failure with its JSON-RPC and HTTP representations."""

    def __init__(
        self,
        code: int,
        message: str,
        *,
        identity: str,
        http_status: int = 400,
        data: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.identity = identity
        self.http_status = http_status
        self.data = dict(data) if data is not None else None

    def as_jsonrpc(self, request_id: str | int | None = None) -> dict[str, Any]:
        error: dict[str, Any] = {"code": self.code, "message": str(self)}
        if self.data is not None:
            error["data"] = self.data
        return {"jsonrpc": "2.0", "id": request_id, "error": error}


@dataclass(frozen=True)
class RawHttpBinding:
    """Validated routing facts; no connection or negotiation state is retained."""

    method: str
    path: str
    protocol_version: str
    response_media_type: str
    name: str | None


def _error(code: int, message: str, identity: str, **data: Any) -> RawProtocolError:
    return RawProtocolError(code, message, identity=identity, data=data or None)


def _header_mismatch(message: str) -> RawProtocolError:
    return _error(HEADER_MISMATCH, message, "HeaderMismatch")


def _invalid_params(message: str) -> RawProtocolError:
    return _error(-32602, message, "InvalidParams")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate object key: {key}")
        result[key] = value
    return result


def parse_raw_json(raw: str | bytes) -> Any:
    """Parse one JSON value, rejecting duplicates and non-JSON numeric constants."""

    def reject_constant(value: str) -> None:
        raise ValueError(f"non-JSON numeric constant: {value}")

    try:
        return json.loads(raw, object_pairs_hook=_unique_object, parse_constant=reject_constant)
    except (UnicodeDecodeError, ValueError) as error:
        raise _error(-32700, "JSON parse error", "ParseError") from error


def _mapping(value: Any, message: str, *, invalid_request: bool = False) -> Mapping[str, Any]:
    if isinstance(value, Mapping):
        return value
    if invalid_request:
        raise _error(-32600, message, "InvalidRequest")
    raise _invalid_params(message)


def _valid_version(value: Any) -> bool:
    if not isinstance(value, str) or not _VERSION_PATTERN.fullmatch(value):
        return False
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


def _request_parts(request: Any) -> tuple[str, Mapping[str, Any], Mapping[str, Any]]:
    request = _mapping(request, "JSON-RPC request must be an object", invalid_request=True)
    if request.get("jsonrpc") != "2.0":
        raise _error(-32600, "jsonrpc must be '2.0'", "InvalidRequest")
    request_id = request.get("id")
    if isinstance(request_id, bool) or not isinstance(request_id, str | int):
        raise _error(-32600, "request id must be a string or integer", "InvalidRequest")
    method = request.get("method")
    if not isinstance(method, str):
        raise _error(-32600, "method must be a string", "InvalidRequest")
    if method not in _MODERN_METHODS:
        raise _error(-32601, f"unknown modern method: {method}", "MethodNotFound")
    params = _mapping(request.get("params"), "params must be an object")
    meta = _mapping(params.get("_meta"), "params._meta must be an object")
    version = meta.get(PROTOCOL_VERSION_META)
    if not _valid_version(version):
        raise _invalid_params(f"required {PROTOCOL_VERSION_META}")
    if not isinstance(meta.get(CLIENT_CAPABILITIES_META), Mapping):
        raise _invalid_params(f"required {CLIENT_CAPABILITIES_META}")
    name_field = _NAME_FIELDS.get(method)
    if name_field is not None and not isinstance(params.get(name_field), str):
        raise _invalid_params(f"required params.{name_field}")
    if method == "tasks/update" and not isinstance(params.get("inputResponses"), Mapping):
        raise _invalid_params("required params.inputResponses")
    return method, params, meta


def _check_supported(version: str) -> None:
    if version != PROTOCOL_VERSION:
        raise RawProtocolError(
            -32022,
            "Unsupported protocol version",
            identity="UnsupportedProtocolVersionError",
            data={"supported": [PROTOCOL_VERSION], "requested": version},
        )


def validate_modern_request(request: Any) -> Mapping[str, Any]:
    """Validate one self-contained modern JSON-RPC request without any prior handshake."""

    request = _mapping(request, "JSON-RPC request must be an object", invalid_request=True)
    method, _, meta = _request_parts(request)
    _check_supported(meta[PROTOCOL_VERSION_META])
    if method in _TASK_METHODS:
        require_tasks_capability(request)
    return request


def tasks_declared(request: Mapping[str, Any]) -> bool:
    """Read Tasks support only from this request's client capabilities."""

    params = request.get("params")
    if not isinstance(params, Mapping):
        raise _invalid_params("invalid per-request client capabilities")
    meta = params.get("_meta")
    if not isinstance(meta, Mapping):
        raise _invalid_params("invalid per-request client capabilities")
    capabilities = meta.get(CLIENT_CAPABILITIES_META)
    if not isinstance(capabilities, Mapping):
        raise _invalid_params("invalid per-request client capabilities")
    extensions = capabilities.get("extensions", {})
    if not isinstance(extensions, Mapping):
        raise _invalid_params("client capability extensions must be an object")
    if TASKS_EXTENSION not in extensions:
        return False
    if not isinstance(extensions[TASKS_EXTENSION], Mapping) or extensions[TASKS_EXTENSION]:
        raise _invalid_params("Tasks capability settings must be an empty object")
    return True


def missing_tasks_capability_error() -> RawProtocolError:
    return RawProtocolError(
        MISSING_REQUIRED_CLIENT_CAPABILITY,
        "Missing required client capability",
        identity="MissingRequiredClientCapability",
        data={"requiredCapabilities": {"extensions": {TASKS_EXTENSION: {}}}},
    )


def require_tasks_capability(request: Mapping[str, Any]) -> None:
    if not tasks_declared(request):
        raise missing_tasks_capability_error()


def _is_sentinel(value: str) -> bool:
    return value.startswith(_SENTINEL_PREFIX) and value.endswith(_SENTINEL_SUFFIX)


def _valid_plain_characters(value: str) -> bool:
    return all(char in " \t" or "!" <= char <= "~" for char in value)


def _plain_safe(value: str) -> bool:
    return (
        bool(value)
        and _valid_plain_characters(value)
        and not value[0].isspace()
        and not value[-1].isspace()
        and not _is_sentinel(value)
    )


def decode_mcp_name(value: str) -> str:
    """Decode a sentinel using canonical Base64 and strict UTF-8, or return safe ASCII."""

    if not _valid_plain_characters(value):
        raise _header_mismatch("Mcp-Name contains invalid header characters")
    if not _is_sentinel(value):
        return value
    payload = value[len(_SENTINEL_PREFIX) : -len(_SENTINEL_SUFFIX)]
    try:
        decoded = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError) as error:
        raise _header_mismatch("Mcp-Name contains invalid Base64") from error
    if base64.b64encode(decoded).decode("ascii") != payload:
        raise _header_mismatch("Mcp-Name Base64 is not canonical")
    try:
        return decoded.decode("utf-8")
    except UnicodeDecodeError as error:
        raise _header_mismatch("Mcp-Name Base64 is not UTF-8") from error


def encode_mcp_name(value: str) -> str:
    """Return the canonical literal or Base64 sentinel representation of a name."""

    if _plain_safe(value):
        return value
    payload = base64.b64encode(value.encode("utf-8")).decode("ascii")
    return f"{_SENTINEL_PREFIX}{payload}{_SENTINEL_SUFFIX}"


def _normalized_headers(headers: Mapping[str, str]) -> dict[str, str]:
    normalized: dict[str, str] = {}
    for name, value in headers.items():
        key = name.lower()
        if key in normalized:
            raise _header_mismatch(f"duplicate HTTP header: {name}")
        normalized[key] = value
    return normalized


def _required_header(headers: Mapping[str, str], name: str) -> str:
    value = headers.get(name.lower())
    if not value:
        raise _header_mismatch(f"required HTTP header: {name}")
    return value


def _parse_accept_member(member: str) -> tuple[str, float]:
    media_type = member.split(";", 1)[0].strip(" \t").lower()
    top_level, subtype = media_type.split("/", 1)
    if top_level == "*" and subtype != "*":
        raise _header_mismatch("Accept contains a malformed wildcard media type")
    message = Message()
    message["Accept"] = member
    parameters = message.get_params(header="accept", failobj=[])[1:]
    parameter_names = [name.lower() for name, _ in parameters]
    if len(parameter_names) != len(set(parameter_names)):
        raise _header_mismatch("Accept contains a duplicate parameter")
    unquoted = _QUOTED_PARAMETER_PATTERN.sub("xx", member)
    qualities = list(_ACCEPT_Q_PATTERN.finditer(unquoted))
    quality_value = qualities[0].group(1) if qualities else "1"
    if not _QVALUE_PATTERN.fullmatch(quality_value):
        raise _header_mismatch("Accept contains an invalid quality value")
    quality = float(quality_value)
    return media_type, quality


def _parse_accept(value: str) -> dict[str, float]:
    qualities: dict[str, float] = {}
    if _ACCEPT_HEADER_PATTERN.fullmatch(value) is None:
        raise _header_mismatch("Accept contains malformed media types")
    members = [match.group().strip(" \t") for match in re.finditer(_ACCEPT_MEMBER_PATTERN, value)]
    for member in members:
        media_type, quality = _parse_accept_member(member)
        if media_type in _ACCEPT_MEDIA_TYPES:
            if media_type in qualities:
                raise _header_mismatch("Accept contains a duplicate supported media range")
            qualities[media_type] = quality
    missing = _ACCEPT_MEDIA_TYPES.difference(qualities)
    if missing or 0 in qualities.values():
        raise _header_mismatch("Accept must make both media types available")
    return qualities


def _validate_transport(
    headers: Mapping[str, str], http_method: str, path: str, response_media_type: str
) -> None:
    if http_method != "POST" or path != "/mcp":
        raise RawProtocolError(
            -32600,
            "modern MCP uses one POST endpoint",
            identity="InvalidTransport",
            http_status=405,
        )
    if "last-event-id" in headers:
        raise _error(-32600, "Last-Event-ID is not modern MCP resumption", "InvalidTransport")
    if not isinstance(response_media_type, str) or response_media_type not in {
        "application/json",
        "text/event-stream",
    }:
        raise RawProtocolError(
            -32600,
            "response must be JSON or request-level SSE",
            identity="InvalidTransport",
            http_status=406,
        )


def _validate_name(
    method: str, params: Mapping[str, Any], headers: Mapping[str, str]
) -> str | None:
    field = _NAME_FIELDS.get(method)
    if field is None:
        return None
    body_name = params[field]
    header = _required_header(headers, "Mcp-Name")
    decoded = decode_mcp_name(header)
    if decoded != body_name or (not _is_sentinel(header) and not _plain_safe(body_name)):
        raise _header_mismatch("Mcp-Name does not match the request body")
    return decoded


def validate_http_request(
    request: Any,
    headers: Mapping[str, str],
    *,
    http_method: str = "POST",
    path: str = "/mcp",
    response_media_type: str = "application/json",
) -> RawHttpBinding:
    """Validate the complete modern HTTP binding for one raw request."""

    normalized = _normalized_headers(headers)
    _validate_transport(normalized, http_method, path, response_media_type)
    _parse_accept(_required_header(normalized, "Accept"))
    header_version = _required_header(normalized, "MCP-Protocol-Version")
    if not _valid_version(header_version):
        raise _header_mismatch("MCP-Protocol-Version is malformed")
    method, params, meta = _request_parts(request)
    body_version = meta[PROTOCOL_VERSION_META]
    if header_version != body_version:
        raise _header_mismatch("MCP-Protocol-Version does not match the request body")
    _check_supported(body_version)
    if _required_header(normalized, "Mcp-Method") != method:
        raise _header_mismatch("Mcp-Method does not match the request body")
    name = _validate_name(method, params, normalized)
    if method in _TASK_METHODS:
        require_tasks_capability(request)
    return RawHttpBinding(method, path, body_version, response_media_type, name)
