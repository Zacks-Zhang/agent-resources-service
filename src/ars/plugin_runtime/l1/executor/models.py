from __future__ import annotations

import math
from dataclasses import dataclass
from enum import StrEnum
from typing import cast

from ars.plugin_runtime.egress_policy import HttpMethod
from ars.plugin_runtime.l1.renderer import CompiledTemplate

type JsonScalar = str | int | float | bool | None
type JsonValue = JsonScalar | list[JsonValue] | dict[str, JsonValue]


class InputFieldType(StrEnum):
    STRING = "string"
    INTEGER = "integer"
    BOOLEAN = "boolean"


class SecretLocation(StrEnum):
    HEADER = "header"
    BODY = "body"


class ExecutorErrorCode(StrEnum):
    INVALID_CONFIG = "invalid_config"
    INPUT_INVALID = "invalid_input"
    POLICY_DENIED = "policy_denied"
    INVALID_TARGET = "invalid_target"
    TOO_MANY_REDIRECTS = "too_many_redirects"
    REQUEST_TOO_LARGE = "request_too_large"
    RESPONSE_TOO_LARGE = "response_too_large"
    TIMEOUT = "timeout"
    TRANSPORT_FAILURE = "transport_failure"
    UNAVAILABLE = "unavailable"
    SECRET_REFLECTION = "secret_reflection"
    INVALID_RESPONSE = "invalid_response"
    UPSTREAM_STATUS = "upstream_status"
    TRUST_DENIED = "trust_denied"
    REVOKED = "revoked"


_MESSAGES = {
    ExecutorErrorCode.INVALID_CONFIG: "The L1 operation configuration is invalid",
    ExecutorErrorCode.INPUT_INVALID: "The L1 operation input is invalid",
    ExecutorErrorCode.POLICY_DENIED: "The upstream target is not allowed",
    ExecutorErrorCode.INVALID_TARGET: "The upstream target is invalid",
    ExecutorErrorCode.TOO_MANY_REDIRECTS: "The redirect limit was exceeded",
    ExecutorErrorCode.REQUEST_TOO_LARGE: "The request body exceeded a limit",
    ExecutorErrorCode.RESPONSE_TOO_LARGE: "The upstream response exceeded a limit",
    ExecutorErrorCode.TIMEOUT: "The upstream request timed out",
    ExecutorErrorCode.TRANSPORT_FAILURE: "The upstream transport failed",
    ExecutorErrorCode.UNAVAILABLE: "The L1 runtime is unavailable",
    ExecutorErrorCode.SECRET_REFLECTION: "The upstream response exposed a secret",
    ExecutorErrorCode.INVALID_RESPONSE: "The upstream response is invalid",
    ExecutorErrorCode.UPSTREAM_STATUS: "The upstream status is not accepted",
    ExecutorErrorCode.TRUST_DENIED: "The provider revision is not currently trusted",
    ExecutorErrorCode.REVOKED: "The provider revision was revoked",
}


class ExecutorError(Exception):
    def __init__(
        self,
        code: ExecutorErrorCode,
        *,
        outcome_unknown: bool = False,
    ) -> None:
        self.code = ExecutorErrorCode(code)
        self.outcome_unknown = outcome_unknown
        super().__init__(_MESSAGES[self.code])


@dataclass(frozen=True, slots=True, kw_only=True)
class InputSchema:
    required: tuple[str, ...]
    properties: tuple[tuple[str, InputFieldType], ...]

    def validate(self, value: object) -> dict[str, JsonScalar]:
        if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
            raise ExecutorError(ExecutorErrorCode.INPUT_INVALID)
        properties = dict(self.properties)
        if set(value) - set(properties) or any(name not in value for name in self.required):
            raise ExecutorError(ExecutorErrorCode.INPUT_INVALID)
        checked: dict[str, JsonScalar] = {}
        for name, item in value.items():
            expected = properties[name]
            valid = (
                (expected is InputFieldType.STRING and isinstance(item, str))
                or (
                    expected is InputFieldType.INTEGER
                    and isinstance(item, int)
                    and not isinstance(item, bool)
                )
                or (expected is InputFieldType.BOOLEAN and isinstance(item, bool))
            )
            if not valid:
                raise ExecutorError(ExecutorErrorCode.INPUT_INVALID)
            checked[name] = cast(JsonScalar, item)
        return checked


@dataclass(frozen=True, slots=True, kw_only=True)
class SecretDestination:
    reference: str
    location: SecretLocation
    name: str
    prefix: str = ""
    body_path: tuple[str, ...] = ()
    allowed_origin: str = ""


@dataclass(frozen=True, slots=True, kw_only=True)
class OutputField:
    name: str
    pointer: tuple[str, ...]


@dataclass(frozen=True, slots=True, kw_only=True)
class L1Operation:
    operation_id: str
    method: HttpMethod
    endpoint: str
    path_template: CompiledTemplate
    query_templates: tuple[tuple[str, CompiledTemplate], ...]
    header_templates: tuple[tuple[str, CompiledTemplate], ...]
    body_template: CompiledTemplate | None
    secrets: tuple[SecretDestination, ...]
    allowed_statuses: tuple[int, ...]
    output: tuple[OutputField, ...]


@dataclass(frozen=True, slots=True, kw_only=True)
class L1RevisionPayload:
    plugin_id: str
    operations: tuple[L1Operation, ...]
    input_schema: InputSchema

    def operation(self, operation_id: str) -> L1Operation:
        for operation in self.operations:
            if operation.operation_id == operation_id:
                return operation
        raise ExecutorError(ExecutorErrorCode.INVALID_CONFIG)


@dataclass(frozen=True, slots=True, kw_only=True)
class BuiltRevision:
    artifact_digest: str
    payload: L1RevisionPayload


@dataclass(frozen=True, slots=True, kw_only=True)
class ToolInvocationContext:
    tenant_id: str
    caller_id: str
    principal_id: str
    request_id: str
    deadline: float | None

    def __post_init__(self) -> None:
        if not all((self.tenant_id, self.caller_id, self.principal_id, self.request_id)):
            raise ValueError("invocation identities and request_id are required")
        if self.deadline is not None and (
            isinstance(self.deadline, bool)
            or not isinstance(self.deadline, (int, float))
            or not math.isfinite(self.deadline)
        ):
            raise ValueError("deadline must be a finite monotonic timestamp")


@dataclass(frozen=True, slots=True, kw_only=True)
class McpTextContent:
    type: str
    text: str = ""

    def __post_init__(self) -> None:
        if self.type != "text":
            raise ValueError("only MCP text content is supported")


@dataclass(frozen=True, slots=True, kw_only=True)
class McpToolResult:
    content: tuple[McpTextContent, ...]
    structured_content: dict[str, JsonValue]
    is_error: bool = False


@dataclass(frozen=True, slots=True, kw_only=True)
class ExecutorAuditEvent:
    request_id: str
    plugin_id: str
    operation_id: str
    revision_id: int
    trust_view_revision: int
    outcome: str
    redirects: int
    response_status: int | None = None
    error_code: ExecutorErrorCode | None = None
