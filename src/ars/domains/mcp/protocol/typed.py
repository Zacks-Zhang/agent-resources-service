"""Typed helpers that fail closed before entering broad protocol unions."""

from typing import Any

from pydantic import TypeAdapter

from .generated import core, tasks

_CONTENT_BLOCK = TypeAdapter(core.ContentBlock)
_INPUT_REQUIRED = TypeAdapter(core.InputRequiredResult)
_CREATE_TASK = TypeAdapter(tasks.CreateTaskResult)
_COMPLETE_RESULT = TypeAdapter(
    core.DiscoverResult
    | core.ListResourcesResult
    | core.ListResourceTemplatesResult
    | core.ReadResourceResult
    | core.SubscriptionsListenResult
    | core.ListPromptsResult
    | core.GetPromptResult
    | core.ListToolsResult
    | core.CallToolResult
    | core.CompleteResult
    | core.CreateMessageResult
    | core.ElicitResult
    | core.ListRootsResult
)
_CONTENT_TAGS = frozenset({"text", "image", "audio", "resource", "resource_link"})
_RESULT_TYPES = frozenset({"complete", "input_required", "task"})


def parse_content_block(value: object) -> Any:
    """Validate a content block without coercing an unknown tag to a known model."""
    if not isinstance(value, dict) or value.get("type") not in _CONTENT_TAGS:
        raise ValueError("unknown content type")
    return _CONTENT_BLOCK.validate_python(value)


def classify_result(value: object) -> Any:
    """Classify a result by its discriminator before validating its concrete shape."""
    if not isinstance(value, dict) or "resultType" not in value:
        raise ValueError("required resultType")
    result_type = value["resultType"]
    if not isinstance(result_type, str) or result_type not in _RESULT_TYPES:
        raise ValueError(f"unknown resultType: {result_type!r}")
    if result_type == "input_required":
        return _INPUT_REQUIRED.validate_python(value)
    if result_type == "task":
        return _CREATE_TASK.validate_python(value)
    return _COMPLETE_RESULT.validate_python(value)
