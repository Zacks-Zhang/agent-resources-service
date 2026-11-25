"""Fail-closed raw MCP result and Tasks extension classification."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from ._naming import is_free_form_extension_key
from .raw_content import (
    validate_content_block,
    validate_error,
    validate_json_value,
    validate_resource_contents,
    validate_server_capabilities,
)
from .raw_headers import (
    PROTOCOL_VERSION,
    RawProtocolError,
    missing_tasks_capability_error,
    require_tasks_capability,
)
from .raw_input import validate_input_requests

_TASK_STATUSES = frozenset({"working", "input_required", "completed", "cancelled", "failed"})
_TASK_METHODS = frozenset({"tasks/get", "tasks/update", "tasks/cancel"})
_SAFE_INT_MAX = 9007199254740991


def _fields(value: str) -> frozenset[str]:
    return frozenset(value.split())


_TASK_BASE_FIELDS = _fields(
    "resultType _meta taskId status statusMessage createdAt lastUpdatedAt ttlMs pollIntervalMs"
)
_DETAILED_TASK_FIELDS = _TASK_BASE_FIELDS | _fields("inputRequests result error")
_DETAILED_STATE_FIELDS = {
    "working": _fields(""),
    "cancelled": _fields(""),
    "input_required": _fields("inputRequests"),
    "completed": _fields("result"),
    "failed": _fields("error"),
}
_DETAILED_STATE_FIELD_NAMES = _fields("inputRequests result error")


@dataclass(frozen=True)
class RawResult:
    """The selected raw result shape and its deliberately separated TTL domains."""

    kind: str
    shape: str
    cache_ttl_ms: int | None = None
    task_ttl_ms: int | None = None


def _invalid(message: str, *, field: str | None = None) -> RawProtocolError:
    data = {"field": field} if field is not None else None
    return RawProtocolError(-32603, message, identity="InvalidResult", data=data)


def _object(value: Any, message: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise _invalid(message)
    return value


def _check_keys(result: Mapping[str, Any], core_fields: frozenset[str]) -> None:
    for key in result:
        if key not in core_fields and not is_free_form_extension_key(key):
            raise _invalid(f"unknown core field: {key}", field=key)


def _required(result: Mapping[str, Any], field: str, expected: type) -> Any:
    value = result.get(field)
    if not isinstance(value, expected) or isinstance(value, bool) and expected is int:
        raise _invalid(f"required {field}", field=field)
    return value


def _optional(value: Mapping[str, Any], field: str, expected: type = str) -> None:
    if field in value:
        _required(value, field, expected)


def _nonnegative_ms(result: Mapping[str, Any], field: str) -> int:
    value = _required(result, field, int)
    if value < 0:
        raise _invalid(f"{field} must be non-negative", field=field)
    return value


def _task_interval(result: Mapping[str, Any], field: str) -> int:
    value = _nonnegative_ms(result, field)
    if value > _SAFE_INT_MAX:
        raise _invalid(f"{field} exceeds the JSON safe integer limit", field=field)
    return value


def _cache_ttl(result: Mapping[str, Any]) -> int:
    ttl = _nonnegative_ms(result, "ttlMs")
    cache_scope = result.get("cacheScope")
    if not isinstance(cache_scope, str) or cache_scope not in {"public", "private"}:
        raise _invalid("unknown cacheScope", field="cacheScope")
    return ttl


def _validate_task(result: Mapping[str, Any], *, detailed: bool) -> int | None:
    status = result.get("status")
    if not isinstance(status, str) or status not in _TASK_STATUSES:
        raise _invalid(f"unknown task status: {status}", field="status")
    required_fields = ("taskId", "createdAt", "lastUpdatedAt", "ttlMs")
    missing = [field for field in required_fields if field not in result]
    if missing:
        message = "; ".join(f"required {field}" for field in missing)
        raise _invalid(message, field=", ".join(missing))
    _required(result, "taskId", str)
    _required(result, "createdAt", str)
    _required(result, "lastUpdatedAt", str)
    ttl = result.get("ttlMs")
    if ttl is not None:
        ttl = _task_interval(result, "ttlMs")
    if "pollIntervalMs" in result:
        _task_interval(result, "pollIntervalMs")
    _optional(result, "statusMessage")
    if not detailed:
        return ttl
    present_state_fields = frozenset(result.keys()) & _DETAILED_STATE_FIELD_NAMES
    disallowed = present_state_fields - _DETAILED_STATE_FIELDS[status]
    if disallowed:
        names = ", ".join(sorted(disallowed))
        raise _invalid(f"{status} task does not allow {names}", field=names)
    if status == "input_required":
        validate_input_requests(_required(result, "inputRequests", Mapping))
    elif status == "completed":
        validate_json_value(_required(result, "result", Mapping))
    elif status == "failed":
        validate_error(_required(result, "error", Mapping))
    return ttl


def _discover(result: Mapping[str, Any]) -> RawResult:
    _check_keys(
        result,
        _fields("resultType _meta ttlMs cacheScope supportedVersions capabilities instructions"),
    )
    versions = _required(result, "supportedVersions", list)
    if not versions or not all(isinstance(version, str) for version in versions):
        raise _invalid("supportedVersions must contain version strings", field="supportedVersions")
    if PROTOCOL_VERSION not in versions:
        raise _invalid("frozen protocol version is not advertised", field="supportedVersions")
    validate_server_capabilities(_required(result, "capabilities", Mapping))
    _optional(result, "instructions")
    return RawResult("complete", "DiscoverResult", cache_ttl_ms=_cache_ttl(result))


def _call_tool(result: Mapping[str, Any]) -> RawResult:
    _check_keys(result, _fields("resultType _meta content structuredContent isError"))
    for block in _required(result, "content", list):
        validate_content_block(block)
    if "structuredContent" in result:
        validate_json_value(result["structuredContent"])
    if "isError" in result and not isinstance(result["isError"], bool):
        raise _invalid("isError must be boolean", field="isError")
    return RawResult("complete", "CallToolResult")


def _read_resource(result: Mapping[str, Any]) -> RawResult:
    _check_keys(result, _fields("resultType _meta contents ttlMs cacheScope"))
    for contents in _required(result, "contents", list):
        validate_resource_contents(contents)
    return RawResult("complete", "ReadResourceResult", cache_ttl_ms=_cache_ttl(result))


def _task_method(
    result: Mapping[str, Any], method: str, request: Mapping[str, Any] | None
) -> RawResult:
    if request is None:
        raise missing_tasks_capability_error()
    require_tasks_capability(request)
    if "cacheScope" in result:
        raise _invalid("Tasks results are not response-cache entries", field="cacheScope")
    if method in {"tasks/update", "tasks/cancel"}:
        _check_keys(result, _fields("resultType _meta"))
        return RawResult("complete", "TaskAcknowledgementResult")
    _check_keys(result, _DETAILED_TASK_FIELDS)
    return RawResult("complete", "GetTaskResult", task_ttl_ms=_validate_task(result, detailed=True))


def _complete(
    result: Mapping[str, Any], method: str, request: Mapping[str, Any] | None
) -> RawResult:
    if method == "server/discover":
        return _discover(result)
    if method == "tools/call":
        return _call_tool(result)
    if method == "resources/read":
        return _read_resource(result)
    if method in _TASK_METHODS:
        return _task_method(result, method, request)
    raise _invalid(f"no raw complete-result validator for {method}")


def _input_required(result: Mapping[str, Any], method: str) -> RawResult:
    if method not in {"tools/call", "resources/read", "prompts/get"}:
        raise _invalid(f"input_required is not valid for {method}")
    if "ttlMs" in result or "cacheScope" in result:
        raise _invalid("input_required must not carry cache hints")
    _check_keys(result, _fields("resultType _meta inputRequests requestState"))
    if "inputRequests" in result:
        validate_input_requests(result["inputRequests"])
    if "requestState" in result:
        _required(result, "requestState", str)
    if "inputRequests" not in result and "requestState" not in result:
        raise _invalid("input_required requires inputRequests or requestState")
    return RawResult("input_required", "InputRequiredResult")


def _task_created(
    result: Mapping[str, Any], method: str, request: Mapping[str, Any] | None
) -> RawResult:
    if method != "tools/call":
        raise _invalid("Tasks only augments tools/call in this release")
    if request is None:
        raise missing_tasks_capability_error()
    require_tasks_capability(request)
    _check_keys(result, _TASK_BASE_FIELDS)
    return RawResult("task", "CreateTaskResult", task_ttl_ms=_validate_task(result, detailed=False))


def classify_result(
    value: Any, *, method: str, request: Mapping[str, Any] | None = None
) -> RawResult:
    """Classify a raw result by resultType first, then by status/content discriminators."""

    result = _object(value, "result must be an object")
    if not isinstance(method, str):
        raise _invalid("method must be a string", field="method")
    kind = result.get("resultType")
    if not isinstance(kind, str):
        raise _invalid("required resultType", field="resultType")
    if "_meta" in result and not isinstance(result["_meta"], Mapping):
        raise _invalid("_meta must be an object", field="_meta")
    if kind == "complete":
        return _complete(result, method, request)
    if kind == "input_required":
        return _input_required(result, method)
    if kind == "task":
        return _task_created(result, method, request)
    raise _invalid(f"unknown resultType: {kind}", field="resultType")
