from __future__ import annotations

from typing import Any

import pytest
from pydantic import TypeAdapter
from raw_vectors import regression_vector, request_vector, result_vector

from ars.domains.mcp.protocol import tasks
from ars.domains.mcp.protocol.raw_headers import RawProtocolError
from ars.domains.mcp.protocol.raw_results import classify_result

STATUSES = ["working", "cancelled", "input_required", "completed", "failed"]
STATE_FIELDS = ("inputRequests", "result", "error")
INVALID_RESULT_CODE = -32603


def _task(status: str) -> dict[str, Any]:
    result = result_vector("get_task")["value"]
    for field in STATE_FIELDS:
        result.pop(field, None)
    result["status"] = status
    if status == "input_required":
        result["inputRequests"] = regression_vector("mrtr", "official")
    elif status == "completed":
        result["result"] = {"content": [{"type": "text", "text": "done"}]}
    elif status == "failed":
        result["error"] = {"code": -32603, "message": "failed"}
    return result


def _validate_raw(result: dict[str, Any]) -> None:
    classify_result(result, method="tasks/get", request=request_vector("tasks_get")[0])


def _validate_typed(result: dict[str, Any]) -> Any:
    return TypeAdapter(tasks.GetTaskResult).validate_python(result)


@pytest.mark.parametrize("status", STATUSES)
def test_each_detailed_task_state_accepts_only_its_required_shape(status: str) -> None:
    result = _task(status)
    _validate_raw(result)
    parsed = _validate_typed(result)
    assert parsed.status == status


@pytest.mark.parametrize(
    ("status", "field", "value"),
    [
        ("working", "inputRequests", {}),
        ("working", "result", {}),
        ("working", "error", {"code": -32603, "message": "failed"}),
        ("cancelled", "inputRequests", {}),
        ("cancelled", "result", {}),
        ("cancelled", "error", {"code": -32603, "message": "failed"}),
        ("input_required", "result", {}),
        ("input_required", "error", {"code": -32603, "message": "failed"}),
        ("completed", "inputRequests", {}),
        ("completed", "error", {"code": -32603, "message": "failed"}),
        ("failed", "inputRequests", {}),
        ("failed", "result", {}),
    ],
)
def test_each_detailed_task_state_rejects_foreign_fields(
    status: str, field: str, value: Any
) -> None:
    result = _task(status)
    result[field] = value

    with pytest.raises(RawProtocolError) as caught:
        _validate_raw(result)
    assert caught.value.code == INVALID_RESULT_CODE
    assert caught.value.identity == "InvalidResult"
    assert "does not allow" in str(caught.value)
    with pytest.raises(ValueError):
        _validate_typed(result)


@pytest.mark.parametrize("field", STATE_FIELDS)
def test_create_task_result_remains_base_task_without_detailed_fields(field: str) -> None:
    result = result_vector("create_task")["value"]
    result[field] = {}

    with pytest.raises(RawProtocolError):
        classify_result(
            result,
            method="tools/call",
            request=request_vector("tools_call_tasks")[0],
        )
    with pytest.raises(ValueError):
        TypeAdapter(tasks.CreateTaskResult).validate_python(result)
