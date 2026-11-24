from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from pydantic import TypeAdapter
from raw_vectors import request_vector, result_vector

from ars.domains.mcp.protocol import core, tasks
from ars.domains.mcp.protocol.raw_headers import RawProtocolError
from ars.domains.mcp.protocol.raw_results import classify_result as classify_raw_result
from ars.domains.mcp.protocol.typed import classify_result as classify_typed_result

INVALID_RESULT_CODE = -32603


def _sampling_value(content: dict[str, Any]) -> dict[str, Any]:
    request = {
        "method": "sampling/createMessage",
        "params": {
            "messages": [{"role": "user", "content": content}],
            "maxTokens": 10,
        },
    }
    return {"resultType": "input_required", "inputRequests": {"sample": request}}


@pytest.mark.parametrize(
    "content",
    [
        {"type": "text", "text": "hello"},
        {"type": "image", "data": "AA==", "mimeType": "image/png"},
        {"type": "audio", "data": "AA==", "mimeType": "audio/wav"},
        {"type": "tool_use", "id": "call-1", "name": "search", "input": {}},
        {
            "type": "tool_result",
            "toolUseId": "call-1",
            "content": [{"type": "text", "text": "done"}],
        },
    ],
)
def test_sampling_accepts_only_its_five_legal_content_variants(content: dict[str, Any]) -> None:
    value = _sampling_value(content)
    assert classify_raw_result(value, method="tools/call").kind == "input_required"
    assert isinstance(classify_typed_result(value), core.InputRequiredResult)


@pytest.mark.parametrize(
    "content",
    [
        {"type": "resource_link", "name": "file", "uri": "file:///tmp/file"},
        {"type": "resource", "resource": {"uri": "file:///tmp/file", "text": "hello"}},
    ],
)
def test_sampling_rejects_general_resource_content_blocks(content: dict[str, Any]) -> None:
    value = _sampling_value(content)
    with pytest.raises(RawProtocolError) as caught:
        classify_raw_result(value, method="tools/call")
    assert caught.value.code == INVALID_RESULT_CODE
    assert caught.value.identity == "InvalidResult"
    assert "unknown sampling content type" in str(caught.value)
    with pytest.raises(ValueError):
        classify_typed_result(value)


def _result_case(
    name: str,
) -> tuple[dict[str, Any], str, dict[str, Any] | None, Callable[[Any], Any]]:
    if name == "read_resource":
        return (
            {"resultType": "complete", "contents": [], "ttlMs": 0, "cacheScope": "private"},
            "resources/read",
            None,
            classify_typed_result,
        )
    vector = result_vector(name)
    method = vector["method"]
    request = request_vector(vector["request"])[0]
    adapter = (
        TypeAdapter(tasks.GetTaskResult).validate_python
        if method == "tasks/get"
        else classify_typed_result
    )
    return vector["value"], method, request, adapter


@pytest.mark.parametrize(
    "name",
    [
        "call_complete",
        "discover_complete",
        "read_resource",
        "create_task",
        "get_task",
        "input_required",
    ],
)
@pytest.mark.parametrize("bad_meta", [7, None])
def test_raw_and_typed_reject_non_object_result_meta(name: str, bad_meta: Any) -> None:
    value, method, request, adapter = _result_case(name)
    value["_meta"] = bad_meta

    with pytest.raises(RawProtocolError) as caught:
        classify_raw_result(value, method=method, request=request)
    assert caught.value.code == INVALID_RESULT_CODE
    assert caught.value.identity == "InvalidResult"
    assert caught.value.data == {"field": "_meta"}
    with pytest.raises(ValueError):
        adapter(value)


def test_valid_result_meta_is_preserved_across_representative_shapes() -> None:
    metadata = {"com.example.vendor/trace": {"values": [1, None, True]}}
    for name in (
        "call_complete",
        "discover_complete",
        "read_resource",
        "create_task",
        "get_task",
        "input_required",
    ):
        value, method, request, adapter = _result_case(name)
        value["_meta"] = metadata

        classify_raw_result(value, method=method, request=request)
        typed = adapter(value)

        assert value["_meta"] == metadata
        dumped = typed.model_dump(mode="json", by_alias=True, exclude_none=True)
        assert dumped["_meta"] == metadata


@pytest.mark.parametrize(
    ("model", "vector_name"),
    [
        (tasks.GetTaskRequest, "tasks_get"),
        (tasks.CancelTaskRequest, "tasks_cancel"),
        (tasks.UpdateTaskRequest, "tasks_update"),
    ],
)
def test_generated_task_request_params_accept_modern_meta(model: Any, vector_name: str) -> None:
    request = request_vector(vector_name)[0]
    parsed = model.model_validate(request)

    assert parsed.method == request["method"]
    dumped = parsed.model_dump(mode="json", by_alias=True, exclude_none=True)
    assert dumped["params"]["_meta"] == request["params"]["_meta"]
