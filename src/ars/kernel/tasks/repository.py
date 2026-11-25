from __future__ import annotations

from collections.abc import Mapping

from sqlalchemy import text
from sqlalchemy.engine import RowMapping
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from .errors import (
    IdempotencyConflictError,
    InvalidAttemptStateError,
    InvalidTaskStateError,
    ResolutionConflictError,
    RevisionConflictError,
    ScopeViolationError,
    StaleLeaseError,
    TaskKernelError,
)
from .models import (
    AttemptState,
    CreateTask,
    Lease,
    Resolution,
    Task,
    TaskAttempt,
    TaskKey,
    TaskOutcome,
    TaskStatus,
    validate_owner,
)

_DB_ERRORS: dict[str, type[TaskKernelError]] = {
    "T0001": StaleLeaseError,
    "T0002": IdempotencyConflictError,
    "T0003": InvalidTaskStateError,
    "T0005": InvalidAttemptStateError,
    "T0006": ResolutionConflictError,
    "T0007": ScopeViolationError,
    "T0008": RevisionConflictError,
}
_MAX_LEASE_SECONDS = 3600


def _key_params(key: TaskKey) -> dict[str, object]:
    return {"tenant_id": key.tenant_id, "caller_id": key.caller_id, "task_id": key.task_id}


def _lease_params(lease: Lease) -> dict[str, object]:
    return _key_params(lease.key) | {
        "owner": lease.owner,
        "attempt": lease.attempt,
        "lease_epoch": lease.lease_epoch,
        "fencing_epoch": lease.fencing_epoch,
    }


def _outcome_params(outcome: TaskOutcome) -> dict[str, object]:
    return {
        "status": outcome.status.value,
        "result_ref": outcome.result_ref,
        "result_digest": outcome.result_digest,
        "error_code": outcome.error_code,
        "error_digest": outcome.error_digest,
        "provider_request_id": outcome.provider_request_id,
    }


def _task(row: RowMapping) -> Task:
    values = dict(row)
    values["status"] = TaskStatus(values["status"])
    if values["resolution_outcome"] is not None:
        values["resolution_outcome"] = TaskStatus(values["resolution_outcome"])
    return Task(**values)


def _attempt(row: RowMapping) -> TaskAttempt:
    values = dict(row)
    values["state"] = AttemptState(values["state"])
    return TaskAttempt(**values)


class TaskRepository:
    """Task commands participate in the caller's transaction; this class never commits."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def _execute(self, statement: str, params: Mapping[str, object]) -> RowMapping | None:
        try:
            result = await self._session.execute(text(statement), dict(params))
        except DBAPIError as exc:
            error_type = _DB_ERRORS.get(getattr(exc.orig, "sqlstate", ""))
            if error_type is None:
                raise
            raise error_type() from exc
        return result.mappings().one_or_none()

    async def create(self, command: CreateTask) -> Task:
        key = TaskKey(command.tenant_id, command.caller_id, command.task_id)
        params = _key_params(key) | {
            "credential_id": command.credential_id,
            "authz_context_hash": command.authz_context_hash,
            "owner_digest": command.owner_digest,
            "domain": command.domain,
            "operation": command.operation,
            "idempotency_key": command.idempotency_key,
            "request_hash": command.request_hash,
            "deadline_at": command.deadline_at,
        }
        row = await self._execute(
            """SELECT * FROM kernel_tasks.create_task(
                :tenant_id, :caller_id, :task_id, :credential_id, :authz_context_hash,
                :owner_digest, :domain, :operation, :idempotency_key, :request_hash, :deadline_at
            )""",
            params,
        )
        assert row is not None
        return _task(row)

    async def get(self, key: TaskKey) -> Task | None:
        row = await self._execute(
            "SELECT * FROM kernel_tasks.tasks WHERE tenant_id = :tenant_id "
            "AND caller_id = :caller_id AND task_id = :task_id",
            _key_params(key),
        )
        return _task(row) if row is not None else None

    async def acquire(self, key: TaskKey, owner: str, lease_seconds: int = 30) -> Task | None:
        validate_owner(owner)
        self._validate_lease_seconds(lease_seconds)
        row = await self._execute(
            "SELECT * FROM kernel_tasks.acquire_task("
            ":tenant_id, :caller_id, :task_id, :owner, :lease_seconds)",
            _key_params(key) | {"owner": owner, "lease_seconds": lease_seconds},
        )
        return _task(row) if row is not None else None

    async def renew(self, lease: Lease, lease_seconds: int = 30) -> Task:
        self._validate_lease_seconds(lease_seconds)
        row = await self._execute(
            """SELECT * FROM kernel_tasks.renew_task(
                :tenant_id, :caller_id, :task_id, :owner, :attempt,
                :lease_epoch, :fencing_epoch, :lease_seconds
            )""",
            _lease_params(lease) | {"lease_seconds": lease_seconds},
        )
        assert row is not None
        return _task(row)

    async def request_cancel(self, key: TaskKey, expected_revision: int) -> Task | None:
        row = await self._execute(
            "SELECT * FROM kernel_tasks.request_cancel("
            ":tenant_id, :caller_id, :task_id, :expected_revision)",
            _key_params(key) | {"expected_revision": expected_revision},
        )
        return _task(row) if row is not None else None

    async def prepare_attempt(self, lease: Lease) -> TaskAttempt:
        return await self._attempt_command("prepare_attempt", lease)

    async def authorize_send(self, lease: Lease) -> TaskAttempt:
        return await self._attempt_command("authorize_send", lease)

    async def recover_attempt(self, lease: Lease) -> TaskAttempt | None:
        row = await self._execute(self._lease_statement("recover_attempt"), _lease_params(lease))
        return _attempt(row) if row is not None else None

    async def complete_attempt(self, lease: Lease, outcome: TaskOutcome) -> TaskAttempt:
        row = await self._execute(
            self._outcome_statement("complete_attempt"),
            _lease_params(lease) | _outcome_params(outcome),
        )
        assert row is not None
        return _attempt(row)

    async def complete(self, lease: Lease, outcome: TaskOutcome) -> Task:
        row = await self._execute(
            self._outcome_statement("complete_task"),
            _lease_params(lease) | _outcome_params(outcome),
        )
        assert row is not None
        return _task(row)

    async def resolve_unknown(self, key: TaskKey, resolution: Resolution) -> Task | None:
        row = await self._execute(
            """SELECT * FROM kernel_tasks.resolve_unknown(
                :tenant_id, :caller_id, :task_id, :outcome, :evidence_digest, :provider_request_id
            )""",
            _key_params(key)
            | {
                "outcome": resolution.outcome.value,
                "evidence_digest": resolution.evidence_digest,
                "provider_request_id": resolution.provider_request_id,
            },
        )
        return _task(row) if row is not None else None

    async def _attempt_command(self, function: str, lease: Lease) -> TaskAttempt:
        row = await self._execute(self._lease_statement(function), _lease_params(lease))
        assert row is not None
        return _attempt(row)

    @staticmethod
    def _lease_statement(function: str) -> str:
        return f"""SELECT * FROM kernel_tasks.{function}(
            :tenant_id, :caller_id, :task_id, :owner, :attempt, :lease_epoch, :fencing_epoch
        )"""

    @staticmethod
    def _outcome_statement(function: str) -> str:
        return f"""SELECT * FROM kernel_tasks.{function}(
            :tenant_id, :caller_id, :task_id, :owner, :attempt, :lease_epoch, :fencing_epoch,
            :status, :result_ref, :result_digest, :error_code, :error_digest, :provider_request_id
        )"""

    @staticmethod
    def _validate_lease_seconds(lease_seconds: int) -> None:
        if not isinstance(lease_seconds, int) or isinstance(lease_seconds, bool):
            raise ValueError("lease_seconds must be an integer")
        if not 1 <= lease_seconds <= _MAX_LEASE_SECONDS:
            raise ValueError("lease_seconds must be between 1 and 3600")
