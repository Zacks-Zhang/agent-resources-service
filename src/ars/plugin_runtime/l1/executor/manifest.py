from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import replace

from ars.plugin_runtime.egress_policy import EgressError, EgressPolicy, HttpMethod
from ars.plugin_runtime.l1.renderer import CompiledTemplate, ErrorCode, L1Renderer, RendererError

from .models import (
    BuiltRevision,
    ExecutorError,
    ExecutorErrorCode,
    InputFieldType,
    InputSchema,
    L1Operation,
    L1RevisionPayload,
    OutputField,
    SecretDestination,
    SecretLocation,
)

_HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_RESTRICTED_HEADERS = frozenset(
    {
        "accept-encoding",
        "connection",
        "content-length",
        "host",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)
_HTTP_STATUS_MIN = 100
_HTTP_STATUS_MAX = 599


def _error(code: ExecutorErrorCode = ExecutorErrorCode.INVALID_CONFIG) -> ExecutorError:
    return ExecutorError(code)


def _object(value: object, keys: set[str]) -> Mapping[str, object]:
    if not isinstance(value, dict) or set(value) != keys:
        raise _error()
    return value


def _string(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise _error()
    return value


def _strings(value: object) -> tuple[str, ...]:
    if (
        not isinstance(value, list)
        or any(not isinstance(item, str) or not item for item in value)
        or len(set(value)) != len(value)
    ):
        raise _error()
    return tuple(value)


def _mapping(value: object) -> Mapping[str, object]:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise _error()
    return value


def _header_name(value: str) -> str:
    normalized = value.strip().lower()
    if not _HEADER_NAME.fullmatch(value) or normalized in _RESTRICTED_HEADERS:
        raise _error()
    return normalized


def _pointer(value: object) -> tuple[str, ...]:
    text = _string(value)
    if not text.startswith("/"):
        raise _error()
    return tuple(part.replace("~1", "/").replace("~0", "~") for part in text[1:].split("/"))


class RevisionBuilder:
    def __init__(self, *, renderer: L1Renderer) -> None:
        self.renderer = renderer

    async def build(self, source: str | bytes) -> BuiltRevision:
        source_bytes = source.encode() if isinstance(source, str) else source
        digest = "sha256:" + hashlib.sha256(source_bytes).hexdigest()
        try:
            parsed = await self.renderer.parse_yaml(source)
            root = _object(parsed, {"schema", "plugin_id", "input", "operations"})
            if root["schema"] != "ars.l1.generic-rest-tool/v1":
                raise _error()
            plugin_id = _string(root["plugin_id"])
            input_schema = self._input_schema(root["input"])
            operations_value = root["operations"]
            if not isinstance(operations_value, list) or not operations_value:
                raise _error()
            operations = tuple([await self._operation(item) for item in operations_value])
            if len({operation.operation_id for operation in operations}) != len(operations):
                raise _error()
            return BuiltRevision(
                artifact_digest=digest,
                payload=L1RevisionPayload(
                    plugin_id=plugin_id,
                    operations=operations,
                    input_schema=input_schema,
                ),
            )
        except RendererError as error:
            code = (
                ExecutorErrorCode.UNAVAILABLE
                if error.code
                in {ErrorCode.TIMEOUT, ErrorCode.UNAVAILABLE, ErrorCode.WORKER_CRASHED}
                else ExecutorErrorCode.INVALID_CONFIG
            )
            raise _error(code) from None

    @staticmethod
    def _input_schema(value: object) -> InputSchema:
        root = _object(value, {"required", "properties"})
        required = _strings(root["required"])
        properties = _mapping(root["properties"])
        if not properties:
            raise _error()
        try:
            fields = tuple((name, InputFieldType(kind)) for name, kind in properties.items())
        except (TypeError, ValueError):
            raise _error() from None
        if set(required) - {name for name, _ in fields}:
            raise _error()
        return InputSchema(required=required, properties=fields)

    async def _compile(self, source: object) -> CompiledTemplate:
        return await self.renderer.compile(_string(source))

    async def _operation(self, value: object) -> L1Operation:
        root = _object(
            value,
            {
                "id",
                "method",
                "endpoint",
                "path_template",
                "query",
                "headers",
                "body_template",
                "secrets",
                "allowed_statuses",
                "output",
            },
        )
        try:
            method = HttpMethod(_string(root["method"]))
        except ValueError:
            raise _error() from None
        query = [
            (_string(name), await self._compile(template))
            for name, template in _mapping(root["query"]).items()
        ]
        headers = [
            (_header_name(name), await self._compile(template))
            for name, template in _mapping(root["headers"]).items()
        ]
        body_value = root["body_template"]
        body_template = None if body_value is None else await self._compile(body_value)
        statuses = root["allowed_statuses"]
        if (
            not isinstance(statuses, list)
            or not statuses
            or any(
                isinstance(status, bool)
                or not isinstance(status, int)
                or not _HTTP_STATUS_MIN <= status <= _HTTP_STATUS_MAX
                for status in statuses
            )
            or len(set(statuses)) != len(statuses)
        ):
            raise _error()
        return L1Operation(
            operation_id=_string(root["id"]),
            method=method,
            endpoint=_string(root["endpoint"]),
            path_template=await self._compile(root["path_template"]),
            query_templates=tuple(query),
            header_templates=tuple(headers),
            body_template=body_template,
            secrets=self._secrets(root["secrets"]),
            allowed_statuses=tuple(statuses),
            output=self._output(root["output"]),
        )

    @staticmethod
    def _secrets(value: object) -> tuple[SecretDestination, ...]:
        if not isinstance(value, list):
            raise _error()
        result: list[SecretDestination] = []
        for item in value:
            root = _object(item, {"reference", "location", "name", "prefix", "body_path"})
            try:
                location = SecretLocation(_string(root["location"]))
            except ValueError:
                raise _error() from None
            prefix = root["prefix"]
            body_path = root["body_path"]
            if not isinstance(prefix, str) or not isinstance(body_path, list):
                raise _error()
            path = _strings(body_path)
            name = _string(root["name"])
            if (location is SecretLocation.HEADER and path) or (
                location is SecretLocation.BODY and (not path or name != "body")
            ):
                raise _error()
            if location is SecretLocation.HEADER:
                name = _header_name(name)
            result.append(
                SecretDestination(
                    reference=_string(root["reference"]),
                    location=location,
                    name=name,
                    prefix=prefix,
                    body_path=path,
                )
            )
        return tuple(result)

    @staticmethod
    def _output(value: object) -> tuple[OutputField, ...]:
        mapping = _mapping(value)
        if not mapping:
            raise _error()
        return tuple(
            OutputField(name=_string(name), pointer=_pointer(path))
            for name, path in mapping.items()
        )


class RevisionValidator:
    def validate(self, *, built: BuiltRevision, policy: EgressPolicy) -> BuiltRevision:
        operations: list[L1Operation] = []
        for operation in built.payload.operations:
            try:
                endpoint = policy.endpoint(operation.endpoint)
                origin = policy.endpoint_origin(operation.endpoint)
            except EgressError as error:
                raise _error() from error
            if operation.method not in endpoint.methods:
                raise _error()
            if (
                operation.secrets
                and origin.startswith("http://")
                and not endpoint.allow_plaintext_secrets
            ):
                raise _error()
            secrets: list[SecretDestination] = []
            for secret in operation.secrets:
                if secret.location is SecretLocation.BODY and (
                    operation.method in {HttpMethod.GET, HttpMethod.HEAD}
                    or operation.body_template is None
                ):
                    raise _error()
                secrets.append(replace(secret, allowed_origin=origin))
            operations.append(replace(operation, secrets=tuple(secrets)))
        payload = replace(built.payload, operations=tuple(operations))
        return replace(built, payload=payload)
