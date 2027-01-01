"""刷新任务与幂等请求：任务状态、有限租约与请求指纹持久化。"""

from __future__ import annotations

from typing import Any, Literal, cast

from sqlalchemy import text
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ars.domains.mcp.application.ports import RefreshTask
from ars.domains.mcp.domain._validation import ensure_identifier
from ars.domains.mcp.domain.identity import digest_payload
from ars.domains.mcp.domain.scope import CallerScope

from ._session import caller_transaction, int_value, optional_text, text_value

TaskStatus = Literal["queued", "running", "succeeded", "failed"]
MAX_LEASE_SECONDS = 3600


class PostgresRefreshTaskRepository:
    def __init__(self, factory: async_sessionmaker[AsyncSession]) -> None:
        self._factory = factory

    async def create(
        self,
        scope: CallerScope,
        *,
        task_id: str,
        idempotency_key: str,
        lease_owner: str,
        lease_seconds: int,
    ) -> bool:
        _validate_lease(lease_owner, lease_seconds)
        request_digest = digest_payload({"task_id": task_id, "idempotency_key": idempotency_key})
        async with caller_transaction(self._factory, scope) as session:
            parameters = _scope(scope) | {
                "task_id": task_id,
                "lease_owner": lease_owner,
                "lease_seconds": lease_seconds,
            }
            await session.execute(
                text(
                    """
                    INSERT INTO mcp.refresh_tasks (
                        tenant_id, caller_id, workspace_id, task_id, status,
                        lease_owner, lease_epoch, lease_expires_at,
                        created_at, updated_at
                    ) VALUES (
                        :tenant_id, :caller_id, :workspace_id, :task_id, 'queued',
                        :lease_owner, 1,
                        clock_timestamp() + make_interval(secs => :lease_seconds),
                        clock_timestamp(), clock_timestamp()
                    )
                    """
                ),
                parameters,
            )
            receipt = await session.execute(
                text(
                    """
                    INSERT INTO mcp.refresh_requests (
                        tenant_id, caller_id, workspace_id, idempotency_key,
                        request_digest, task_id, created_at
                    ) VALUES (
                        :tenant_id, :caller_id, :workspace_id, :idempotency_key,
                        :request_digest, :task_id, clock_timestamp()
                    )
                    ON CONFLICT (tenant_id, caller_id, workspace_id, idempotency_key)
                    DO NOTHING
                    """
                ),
                parameters | {"idempotency_key": idempotency_key, "request_digest": request_digest},
            )
            row_count = cast(CursorResult[Any], receipt).rowcount
            if row_count == 0:
                await session.execute(
                    text(
                        """
                        DELETE FROM mcp.refresh_tasks
                        WHERE tenant_id = :tenant_id AND caller_id = :caller_id
                          AND workspace_id = :workspace_id AND task_id = :task_id
                        """
                    ),
                    parameters,
                )
                return False
            return True

    async def finish(  # noqa: PLR0913 - refresh lease fencing contract fixed by planning §4.5.4
        self,
        scope: CallerScope,
        *,
        task_id: str,
        status: Literal["succeeded", "failed"],
        snapshot_revision: int | None,
        error_code: str | None = None,
        lease_owner: str,
        lease_epoch: int,
    ) -> bool:
        ensure_identifier(lease_owner, "lease_owner")
        async with caller_transaction(self._factory, scope) as session:
            result = await session.execute(
                text(
                    """
                    UPDATE mcp.refresh_tasks SET status = :status,
                        result_snapshot_revision = :snapshot_revision,
                        error_code = :error_code,
                        updated_at = clock_timestamp()
                    WHERE tenant_id = :tenant_id AND caller_id = :caller_id
                      AND workspace_id = :workspace_id AND task_id = :task_id
                      AND lease_owner = :lease_owner AND lease_epoch = :lease_epoch
                      AND status IN ('queued', 'running')
                    """
                ),
                _scope(scope)
                | {
                    "task_id": task_id,
                    "status": status,
                    "snapshot_revision": snapshot_revision,
                    "error_code": error_code,
                    "lease_owner": lease_owner,
                    "lease_epoch": lease_epoch,
                },
            )
            return cast(CursorResult[Any], result).rowcount == 1

    async def renew(
        self,
        scope: CallerScope,
        *,
        task_id: str,
        lease_owner: str,
        lease_epoch: int,
        lease_seconds: int,
    ) -> bool:
        _validate_lease(lease_owner, lease_seconds)
        async with caller_transaction(self._factory, scope) as session:
            result = await session.execute(
                text(
                    """
                    UPDATE mcp.refresh_tasks SET
                        lease_expires_at = clock_timestamp()
                            + make_interval(secs => :lease_seconds),
                        updated_at = clock_timestamp()
                    WHERE tenant_id = :tenant_id AND caller_id = :caller_id
                      AND workspace_id = :workspace_id AND task_id = :task_id
                      AND lease_owner = :lease_owner AND lease_epoch = :lease_epoch
                      AND status IN ('queued', 'running')
                    """
                ),
                _scope(scope)
                | {
                    "task_id": task_id,
                    "lease_owner": lease_owner,
                    "lease_epoch": lease_epoch,
                    "lease_seconds": lease_seconds,
                },
            )
            return cast(CursorResult[Any], result).rowcount == 1

    async def load(self, scope: CallerScope, task_id: str) -> RefreshTask | None:
        async with caller_transaction(self._factory, scope) as session:
            parameters = _scope(scope) | {"task_id": task_id}
            await session.execute(
                text(
                    """
                    UPDATE mcp.refresh_tasks
                    SET status = 'failed', error_code = 'refresh_task_lost',
                        updated_at = clock_timestamp()
                    WHERE tenant_id = :tenant_id AND caller_id = :caller_id
                      AND workspace_id = :workspace_id AND task_id = :task_id
                      AND status IN ('queued', 'running')
                      AND lease_expires_at <= clock_timestamp()
                    """
                ),
                parameters,
            )
            row = (
                (
                    await session.execute(
                        text(
                            """
                        SELECT task_id, status, result_snapshot_revision, error_code
                        FROM mcp.refresh_tasks
                        WHERE tenant_id = :tenant_id AND caller_id = :caller_id
                          AND workspace_id = :workspace_id AND task_id = :task_id
                        """
                        ),
                        parameters,
                    )
                )
                .mappings()
                .one_or_none()
            )
            return None if row is None else _task(row)

    async def load_by_key(self, scope: CallerScope, idempotency_key: str) -> RefreshTask | None:
        async with caller_transaction(self._factory, scope) as session:
            parameters = _scope(scope) | {"idempotency_key": idempotency_key}
            await session.execute(
                text(
                    """
                    UPDATE mcp.refresh_tasks t
                    SET status = 'failed', error_code = 'refresh_task_lost',
                        updated_at = clock_timestamp()
                    FROM mcp.refresh_requests r
                    WHERE r.tenant_id = t.tenant_id AND r.caller_id = t.caller_id
                      AND r.workspace_id = t.workspace_id AND r.task_id = t.task_id
                      AND r.tenant_id = :tenant_id AND r.caller_id = :caller_id
                      AND r.workspace_id = :workspace_id
                      AND r.idempotency_key = :idempotency_key
                      AND t.status IN ('queued', 'running')
                      AND t.lease_expires_at <= clock_timestamp()
                    """
                ),
                parameters,
            )
            row = (
                (
                    await session.execute(
                        text(
                            """
                        SELECT t.task_id, t.status, t.result_snapshot_revision, t.error_code
                        FROM mcp.refresh_tasks t
                        JOIN mcp.refresh_requests r
                          ON r.tenant_id = t.tenant_id AND r.caller_id = t.caller_id
                         AND r.workspace_id = t.workspace_id AND r.task_id = t.task_id
                        WHERE r.tenant_id = :tenant_id AND r.caller_id = :caller_id
                          AND r.workspace_id = :workspace_id
                          AND r.idempotency_key = :idempotency_key
                        """
                        ),
                        parameters,
                    )
                )
                .mappings()
                .one_or_none()
            )
            return None if row is None else _task(row)


def _validate_lease(lease_owner: str, lease_seconds: int) -> None:
    ensure_identifier(lease_owner, "lease_owner")
    if (
        isinstance(lease_seconds, bool)
        or not isinstance(lease_seconds, int)
        or not 1 <= lease_seconds <= MAX_LEASE_SECONDS
    ):
        raise ValueError(f"lease_seconds must be between 1 and {MAX_LEASE_SECONDS}")


def _scope(scope: CallerScope) -> dict[str, object]:
    return {
        "tenant_id": scope.tenant_id,
        "caller_id": scope.caller_id,
        "workspace_id": scope.workspace_id,
    }


def _task(row: object) -> RefreshTask:
    if not hasattr(row, "__getitem__"):
        raise TypeError("refresh task row must be a mapping")
    value = cast(dict[str, object], row)
    raw_revision = value["result_snapshot_revision"]
    result = None if raw_revision is None else int_value(value, "result_snapshot_revision")
    return RefreshTask(
        task_id=text_value(value, "task_id"),
        status=cast(TaskStatus, text_value(value, "status")),
        snapshot_revision=result,
        error_code=optional_text(value, "error_code"),
    )
