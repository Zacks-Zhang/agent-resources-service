from __future__ import annotations

import json
from pathlib import Path

import pytest

from ars.contracts.schema import ContractValidationError, validate_contract

ROOT = Path(__file__).resolve().parents[3]
DIGEST = "sha256:" + "0123456789abcdef" * 4


def load(name: str):
    return json.loads((ROOT / "contracts" / "common" / name).read_text())


def problem(**changes):
    value = {
        "type": "urn:ars:error:invalid-request",
        "title": "Invalid request",
        "status": 400,
        "detail": "The request body is invalid.",
        "instance": "urn:ars:request:req-1",
        "code": "invalid_request",
        "request_id": "req-1",
        "retryable": False,
        "details": [{"field": "name", "code": "required", "message": "name is required"}],
    }
    value.update(changes)
    return value


def task(**changes):
    value = {
        "task_id": "task-1",
        "tenant_id": "tenant-a",
        "caller_id": "caller-a",
        "domain": "knowledge",
        "operation": "knowledge.ingest",
        "status": "queued",
        "request_hash": DIGEST,
        "task_owner_identity_digest": DIGEST,
        "authz_context_hash": DIGEST,
        "attempt": 0,
        "created_at": "2026-11-21T00:00:00Z",
        "updated_at": "2026-11-21T00:00:00Z",
        "deadline_at": "2026-11-21T00:10:00Z",
    }
    value.update(changes)
    return value


def test_problem_details_real_schema_accepts_complete_instance():
    validate_contract(problem(), load("problem-details.schema.json"))


@pytest.mark.parametrize(
    "change",
    [
        {"status": True},
        {"status": 600},
        {"type": "not absolute"},
        {"request_id": "bad id"},
        {"code": "invalid_request\n"},
        {"extensions": {"stack": "denied"}},
        {"retryable": False, "retry_after_ms": 10},
        {"retry_after_ms": 9007199254740992},
        {"unexpected": 1},
        {"details": [{"code": "x", "message": "x", "stack": "hidden"}]},
    ],
)
def test_problem_details_rejects_core_drift(change):
    with pytest.raises(ContractValidationError):
        validate_contract(problem(**change), load("problem-details.schema.json"))


def test_problem_details_missing_required_member_has_path():
    value = problem()
    del value["code"]
    with pytest.raises(ContractValidationError, match="missing required property 'code'"):
        validate_contract(value, load("problem-details.schema.json"))


def test_retryable_problem_can_include_safe_delay_and_extensions():
    value = problem(
        retryable=True, retry_after_ms=250, extensions={"com.omniagent.ars/hint": "later"}
    )
    validate_contract(value, load("problem-details.schema.json"))


@pytest.mark.parametrize(
    "status",
    [
        "queued",
        "running",
        "input_required",
        "cancel_requested",
        "succeeded",
        "failed",
        "cancelled",
        "outcome_unknown",
    ],
)
def test_task_status_enum_and_terminal_evidence(status):
    value = task(status=status)
    if status == "succeeded":
        value["result_ref"] = "s3://bucket/task-1/result"
    if status == "failed":
        value["error"] = problem(status=500)
    validate_contract(value, load("task.schema.json"))


def test_task_accepts_lease_progress_and_unknown_outcome_resolution():
    value = task(
        status="outcome_unknown",
        lease={
            "lease_owner": "worker-a",
            "lease_epoch": 3,
            "fencing_epoch": 4,
            "acquired_at": "2026-11-21T00:00:00Z",
            "lease_expires_at": "2026-11-21T00:05:00Z",
            "heartbeat_at": "2026-11-21T00:01:00Z",
        },
        progress={"percent_basis_points": 4500, "message": "waiting for reconciliation"},
        resolution={
            "outcome": "succeeded",
            "resolved_at": "2026-11-21T00:02:00Z",
            "evidence_ref": "s3://bucket/task-1/evidence",
            "evidence_hash": DIGEST,
        },
    )
    validate_contract(value, load("task.schema.json"))


@pytest.mark.parametrize(
    "value",
    [
        task(status="succeeded"),
        task(status="failed"),
        task(status="running", resolution={"outcome": "failed"}),
        task(status="unknown"),
        task(task_owner_identity_digest="00"),
        task(attempt=True),
        task(attempt=9007199254740992),
        task(result_ref="https://example.com/a b"),
        task(extra=None),
        task(extensions={"raw_provider_response": "denied"}),
        task(lease={"lease_owner": "worker-a", "lease_epoch": 1}),
    ],
)
def test_task_rejects_missing_evidence_drift_and_invalid_fields(value):
    with pytest.raises(ContractValidationError):
        validate_contract(value, load("task.schema.json"))


def test_task_error_uses_the_same_problem_contract():
    schema = load("task.schema.json")
    expected = {
        k: v
        for k, v in load("problem-details.schema.json").items()
        if k not in {"$schema", "$id", "title", "$defs"}
    }
    assert schema["$defs"]["ProblemDetails"] == expected
    value = task(
        status="failed", error=problem(details=[{"code": "bad", "message": "bad", "raw": "secret"}])
    )
    with pytest.raises(ContractValidationError) as caught:
        validate_contract(value, schema)
    assert caught.value.path == "$.error.details[0].raw"
