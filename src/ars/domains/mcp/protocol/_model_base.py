"""Shared Pydantic configuration for generated MCP wire models."""

import math
import re
from typing import Any, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

_LABEL = r"[A-Za-z](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
_NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
_EXTENSION_KEY = re.compile(rf"{_LABEL}(?:\.{_LABEL})+/{_NAME}")
_RESERVED_SECOND_LABELS = frozenset({"mcp", "modelcontextprotocol"})


def optional_field(**kwargs: Any) -> Any:
    """Use a None default without admitting an explicit null wire value."""
    return Field(default=None, **kwargs)


class ClosedModel(BaseModel):
    """A core object that does not accept undeclared wire fields."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        validate_by_alias=True,
        validate_by_name=False,
        serialize_by_alias=True,
    )


class OpenModel(BaseModel):
    """A protocol-approved extension container that preserves raw JSON values."""

    model_config = ConfigDict(
        extra="allow",
        strict=True,
        validate_by_alias=True,
        validate_by_name=False,
        serialize_by_alias=True,
    )

    @model_validator(mode="after")
    def validate_extra_json(self) -> Self:
        for key, value in (self.__pydantic_extra__ or {}).items():
            validate_json_value({key: value})
        return self


class ResultModel(OpenModel):
    """A result whose extra fields use non-reserved reverse-domain keys."""

    @model_validator(mode="after")
    def validate_extension_keys(self) -> Self:
        for key in self.__pydantic_extra__ or {}:
            if not _valid_result_extension(key):
                raise ValueError(f"invalid result extension key: {key!r}")
        return self


class InputRequiredResultModel(ResultModel):
    """An MRTR result with at least one input continuation field."""

    @model_validator(mode="after")
    def validate_input_continuation(self) -> Self:
        if (
            getattr(self, "input_requests", None) is None
            and getattr(self, "request_state", None) is None
        ):
            raise ValueError("input_required needs inputRequests or requestState")
        return self


def _valid_result_extension(key: str) -> bool:
    if not _valid_extension_key(key):
        return False
    second_label = key.split("/", 1)[0].split(".")[1]
    return second_label.lower() not in _RESERVED_SECOND_LABELS


def _valid_extension_key(key: object) -> bool:
    return isinstance(key, str) and _EXTENSION_KEY.fullmatch(key) is not None


def validate_capabilities_extensions(value: Any) -> Any:
    """Validate mandatory-prefixed capability keys without limiting JSON values."""
    if type(value) is not dict:
        return value
    for key in value:
        if not _valid_extension_key(key):
            raise ValueError(f"invalid capability extension key: {key!r}")
    return value


def validate_json_value(value: Any) -> Any:
    """Preserve real JSON values while rejecting Python-only container coercion."""
    if not _is_json_scalar(value):
        if type(value) is list:
            for child in value:
                validate_json_value(child)
        elif type(value) is dict:
            for key, child in value.items():
                if type(key) is not str:
                    raise ValueError(f"non-JSON object key: {key!r}")
                validate_json_value(child)
        else:
            raise ValueError(f"non-JSON value: {type(value).__name__}")
    return value


def _is_json_scalar(value: Any) -> bool:
    return (
        value is None
        or type(value) in {str, bool, int}
        or (type(value) is float and math.isfinite(value))
    )
