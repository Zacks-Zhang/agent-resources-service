from datetime import UTC, datetime
from typing import Any, cast
from uuid import UUID

import pytest

from ars.kernel.tasks.errors import InvalidTaskStateError
from ars.kernel.tasks.models import (
    AttemptState,
    CreateTask,
    Lease,
    Resolution,
    Task,
    TaskAttempt,
    TaskKey,
    TaskOutcome,
    TaskStatus,
)

TENANT = "tenant-1"
CALLER = "caller-1"
TASK_ID = UUID("12345678-1234-5678-1234-567812345678")
KEY = TaskKey(TENANT, CALLER, TASK_ID)
DIGEST = "a" * 64
NOW = datetime.now(UTC)


def make_task(**overrides: object) -> Task:
    values: dict[str, object] = {
        "tenant_id": TENANT,
        "caller_id": CALLER,
        "task_id": TASK_ID,
        "credential_id": "credential-1",
        "authz_context_hash": DIGEST,
        "owner_digest": DIGEST,
        "domain": "model",
        "operation": "responses",
        "idempotency_key": "request-1",
        "request_hash": DIGEST,
        "status": TaskStatus.RUNNING,
        "attempt": 1,
        "revision": 2,
        "lease_owner": "worker-1",
        "lease_epoch": 1,
        "fencing_epoch": 1,
        "acquired_at": NOW,
        "expires_at": NOW,
        "heartbeat_at": NOW,
        "deadline_at": None,
        "result_ref": None,
        "result_digest": None,
        "error_code": None,
        "error_digest": None,
        "provider_request_id": None,
        "resolution_outcome": None,
        "resolution_evidence_digest": None,
        "resolution_provider_request_id": None,
        "resolved_at": None,
        "created_at": NOW,
        "updated_at": NOW,
        "completed_at": None,
    }
    values.update(overrides)
    return Task(**cast(Any, values))


def make_create(**overrides: object) -> CreateTask:
    values: dict[str, object] = {
        "tenant_id": TENANT,
        "caller_id": CALLER,
        "credential_id": "credential-1",
        "authz_context_hash": DIGEST,
        "owner_digest": DIGEST,
        "domain": "model",
        "operation": "responses",
        "idempotency_key": "request-1",
        "request_hash": DIGEST,
        "task_id": TASK_ID,
    }
    values.update(overrides)
    return CreateTask(**cast(Any, values))


@pytest.mark.parametrize(
    "field", ["tenant_id", "caller_id", "credential_id", "domain", "operation"]
)
def test_create_rejects_empty_required_fields(field: str) -> None:
    with pytest.raises(ValueError, match="non-empty"):
        make_create(**{field: ""})


@pytest.mark.parametrize("domain", ["skill", "mcp", "knowledge", "ontology", "memory", "model"])
def test_create_accepts_all_supported_domains(domain: str) -> None:
    assert make_create(domain=domain).domain == domain


@pytest.mark.parametrize("domain", ["custom", "Model"])
def test_create_rejects_unsupported_domain(domain: str) -> None:
    with pytest.raises(ValueError, match="unsupported task domain"):
        make_create(domain=domain)


@pytest.mark.parametrize(
    ("field", "value"),
    [("tenant_id", "bad/tenant"), ("caller_id", "bad/caller")],
)
def test_create_rejects_invalid_scope_identifiers(field: str, value: str) -> None:
    with pytest.raises(ValueError, match="invalid"):
        make_create(**{field: value})


@pytest.mark.parametrize("field", ["authz_context_hash", "owner_digest", "request_hash"])
def test_create_requires_real_digests(field: str) -> None:
    with pytest.raises(ValueError, match="SHA-256"):
        make_create(**{field: "not-a-digest"})


@pytest.mark.parametrize("key", ["", "contains space", "slash/key", "x" * 256])
def test_create_validates_idempotency_key(key: str) -> None:
    with pytest.raises(ValueError, match="idempotency_key"):
        make_create(idempotency_key=key)


def test_create_defaults_to_a_unique_task_id() -> None:
    values = make_create().__dict__.copy()
    del values["task_id"]

    first = CreateTask(**cast(Any, values))
    second = CreateTask(**cast(Any, values))

    assert first.task_id != second.task_id


def test_required_fields_must_be_trimmed_and_bounded() -> None:
    with pytest.raises(ValueError, match="trimmed"):
        make_create(domain=" model ")
    with pytest.raises(ValueError, match="at most 64"):
        make_create(domain="x" * 65)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("attempt", 0),
        ("lease_epoch", 0),
        ("fencing_epoch", 0),
        ("owner", ""),
        ("owner", " owner"),
        ("owner", "owner "),
        ("owner", "\u00a0owner"),
        ("owner", "x" * 256),
    ],
)
def test_lease_requires_current_positive_fencing_values(field: str, value: object) -> None:
    values = {"owner": "worker-1", "attempt": 1, "lease_epoch": 1, "fencing_epoch": 1}
    values[field] = value
    with pytest.raises(ValueError):
        Lease(KEY, **cast(Any, values))


def test_task_exposes_key_and_exact_lease() -> None:
    task = make_task()

    assert task.key == KEY
    assert task.current_lease() == Lease(KEY, "worker-1", 1, 1, 1)


def test_unacquired_task_has_no_lease() -> None:
    task = make_task(
        status=TaskStatus.QUEUED,
        attempt=0,
        lease_owner=None,
        lease_epoch=0,
        fencing_epoch=0,
        acquired_at=None,
        expires_at=None,
        heartbeat_at=None,
    )

    with pytest.raises(InvalidTaskStateError, match="no acquired lease"):
        task.current_lease()


def test_outcome_supports_controlled_result_error_and_cancellation() -> None:
    success = TaskOutcome(TaskStatus.SUCCEEDED, "s3://result", DIGEST, provider_request_id="p-1")
    failure = TaskOutcome(TaskStatus.FAILED, error_code="upstream_failed", error_digest=DIGEST)
    cancelled = TaskOutcome(TaskStatus.CANCELLED)

    assert success.result_ref == "s3://result"
    assert failure.error_code == "upstream_failed"
    assert cancelled.status is TaskStatus.CANCELLED


@pytest.mark.parametrize(
    "outcome",
    [
        TaskOutcome(TaskStatus.CANCELLED),
        TaskOutcome(TaskStatus.SUCCEEDED, "s3://result", DIGEST),
        TaskOutcome(TaskStatus.FAILED, error_code="failed", error_digest=DIGEST),
    ],
)
def test_resolution_is_controlled_and_idempotent_by_value(outcome: TaskOutcome) -> None:
    resolution = Resolution(outcome.status, DIGEST, outcome.provider_request_id)

    assert resolution == Resolution(outcome.status, DIGEST, outcome.provider_request_id)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"status": TaskStatus.QUEUED},
        {"status": TaskStatus.SUCCEEDED},
        {
            "status": TaskStatus.SUCCEEDED,
            "result_ref": "result",
            "result_digest": DIGEST,
            "error_code": "failed",
        },
        {"status": TaskStatus.FAILED, "error_code": "failed"},
        {
            "status": TaskStatus.FAILED,
            "error_code": "failed",
            "error_digest": DIGEST,
            "result_ref": "unexpected",
        },
        {"status": TaskStatus.CANCELLED, "result_ref": "unexpected"},
        {"status": TaskStatus.SUCCEEDED, "result_ref": "result", "result_digest": "bad"},
        {"status": TaskStatus.FAILED, "error_code": "Bad Code", "error_digest": DIGEST},
        {"status": TaskStatus.CANCELLED, "provider_request_id": " "},
    ],
)
def test_outcome_rejects_ambiguous_or_uncontrolled_values(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        TaskOutcome(**cast(Any, kwargs))


@pytest.mark.parametrize(
    "kwargs",
    [
        {"outcome": TaskStatus.OUTCOME_UNKNOWN, "evidence_digest": DIGEST},
        {"outcome": TaskStatus.SUCCEEDED, "evidence_digest": "bad"},
        {"outcome": TaskStatus.SUCCEEDED, "evidence_digest": DIGEST, "provider_request_id": ""},
    ],
)
def test_resolution_rejects_invalid_evidence(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        Resolution(**cast(Any, kwargs))


def test_attempt_record_exposes_full_key() -> None:
    attempt = TaskAttempt(
        TENANT,
        CALLER,
        TASK_ID,
        1,
        DIGEST,
        "ars:attempt-1",
        AttemptState.PREPARED,
        "worker-1",
        1,
        1,
        None,
        None,
        None,
        None,
        None,
        NOW,
        None,
        None,
        None,
    )

    assert attempt.key == KEY
    assert attempt.state is AttemptState.PREPARED
