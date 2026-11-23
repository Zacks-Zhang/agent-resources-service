"""Shared Pydantic configuration for generated MCP wire models."""

import re
from typing import Any, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

_LABEL = r"[A-Za-z](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
_NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
_RESULT_EXTENSION = re.compile(rf"{_LABEL}(?:\.{_LABEL})+/{_NAME}")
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
    if _RESULT_EXTENSION.fullmatch(key) is None:
        return False
    second_label = key.split("/", 1)[0].split(".")[1]
    return second_label.lower() not in _RESERVED_SECOND_LABELS
