"""基础设施单元：行值类型分支、JSON 形状校验、头白名单、CAS/状态错误与内存事务语义。"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from model.sync.infra_support import (
    CALLER_A,
    CALLER_B,
    NOW,
    FixedClock,
    completed,
    in_progress,
    make_endpoint,
    make_invocation,
    make_model,
    postgres_backend,
    succeeded,
)
from model.sync.runtime import ModelPostgres
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError

from ars.domains.model.domain.errors import CallerScopeMismatch, InvocationStateError
from ars.domains.model.domain.models import body_digest
from ars.domains.model.infrastructure import (
    RESPONSE_HEADER_ALLOWLIST,
    IdempotencyStateError,
    InMemoryModelUnitOfWork,
    PostgresModelUnitOfWork,
    replayable_headers,
)
from ars.domains.model.infrastructure._rows import (
    candidates_from_json,
    capabilities_from_json,
    policy_from_json,
    stored_response_from_row,
)
from ars.domains.model.infrastructure._session import (
    bool_value,
    bytes_value,
    datetime_value,
    ensure_scope,
    int_value,
    json_array_value,
    json_object_value,
    json_value,
    optional_datetime,
    optional_int,
    optional_text,
    scope_parameters,
    text_value,
    uuid_value,
)

DIGEST = "sha256:" + "a" * 64
COUNT = 3


def test_row_value_helpers_reject_wrong_types() -> None:
    with pytest.raises(TypeError, match="name must be text"):
        text_value({"name": 1}, "name")
    with pytest.raises(TypeError, match="name must be text or null"):
        optional_text({"name": 1}, "name")
    with pytest.raises(TypeError, match="count must be an integer"):
        int_value({"count": True}, "count")
    with pytest.raises(TypeError, match="count must be an integer"):
        int_value({"count": "1"}, "count")
    with pytest.raises(TypeError, match="flag must be a boolean"):
        bool_value({"flag": 1}, "flag")
    with pytest.raises(TypeError, match="at must be a datetime"):
        datetime_value({"at": "2026-01-01"}, "at")
    with pytest.raises(TypeError, match="at must be a datetime or null"):
        optional_datetime({"at": "2026-01-01"}, "at")
    with pytest.raises(TypeError, match="id must be a UUID"):
        uuid_value({"id": "1"}, "id")
    with pytest.raises(TypeError, match="body must be a JSON object"):
        json_object_value({"body": "[1, 2]"}, "body")
    with pytest.raises(TypeError, match="body must be a JSON array"):
        json_array_value({"body": "{}"}, "body")
    with pytest.raises(TypeError, match="body must be bytes"):
        bytes_value({"body": 1}, "body")
    with pytest.raises(TypeError, match="body must be bytes"):
        bytes_value({"body": "abc"}, "body")
    with pytest.raises(json.JSONDecodeError):
        json_value({"body": "{"}, "body")


def test_row_value_helpers_decode_json_text_and_nulls() -> None:
    uid = UUID(int=7)
    at = datetime(2026, 12, 5, tzinfo=UTC)
    row = {"name": "x", "opt": None, "count": None, "at": None, "id": None}
    assert text_value(row, "name") == "x"
    assert optional_text(row, "opt") is None
    assert optional_int(row, "count") is None
    assert optional_datetime(row, "at") is None
    assert bool_value({"flag": True}, "flag") is True
    assert int_value({"count": COUNT}, "count") == COUNT
    assert optional_int({"count": COUNT}, "count") == COUNT
    assert datetime_value({"at": at}, "at") == at
    assert optional_datetime({"at": at}, "at") == at
    assert uuid_value({"id": uid}, "id") == uid
    assert json_value({"body": "[1]"}, "body") == [1]
    assert json_value({"body": [1]}, "body") == [1]
    assert json_object_value({"body": '{"a": 1}'}, "body") == {"a": 1}
    assert json_array_value({"body": '[{"a": 1}]'}, "body") == [{"a": 1}]
    assert bytes_value({"body": memoryview(b"abc")}, "body") == b"abc"
    assert bytes_value({"body": bytearray(b"abc")}, "body") == b"abc"
    assert scope_parameters(CALLER_A) == {"tenant_id": "tenant-1", "caller_id": "caller-a"}
    ensure_scope(CALLER_A, CALLER_A)
    with pytest.raises(CallerScopeMismatch):
        ensure_scope(CALLER_A, CALLER_B)


def test_json_shapes_are_validated_strictly() -> None:
    assert (
        capabilities_from_json(
            {
                "chat": True,
                "tools": False,
                "vision": False,
                "embedding": False,
                "rerank": False,
                "json_schema": False,
                "stream": False,
            }
        ).chat
        is True
    )
    with pytest.raises(TypeError, match="JSON object"):
        capabilities_from_json([])
    with pytest.raises(TypeError, match="seven capability names"):
        capabilities_from_json({"chat": True})
    with pytest.raises(TypeError, match="candidates must be a JSON array"):
        candidates_from_json({})
    with pytest.raises(TypeError, match="candidate must be a JSON object"):
        candidates_from_json(["x"])
    with pytest.raises(TypeError, match="JSON object"):
        policy_from_json("x")
    completed_row = {
        "operation": "chat",
        "idempotency_key": "k",
        "request_hash": DIGEST,
        "principal_digest": DIGEST,
        "state": "completed",
        "http_status": 200,
        "response_headers": '{"content-type": 1}',
        "response_body": bytearray(b"{}"),
        "response_digest": body_digest(b"{}"),
        "expires_at": NOW,
    }
    with pytest.raises(TypeError, match="header names to strings"):
        stored_response_from_row(completed_row)
    completed_row["response_headers"] = '{"content-type": "application/json"}'
    assert stored_response_from_row(completed_row).response_body == b"{}"
    completed_row["response_body"] = memoryview(b"{}")
    assert stored_response_from_row(completed_row).response_body == b"{}"
    in_progress_row = {
        **completed_row,
        "state": "in_progress",
        "http_status": None,
        "response_headers": None,
        "response_body": None,
        "response_digest": None,
    }
    assert stored_response_from_row(in_progress_row).response_body == b""


def test_replayable_headers_keep_only_allow_list() -> None:
    headers = {"content-type": "application/json", "retry-after": "1", "date": "now"}
    assert replayable_headers(headers) == {"content-type": "application/json", "retry-after": "1"}
    assert frozenset({"content-type", "x-should-retry", "retry-after"}) == RESPONSE_HEADER_ALLOWLIST


@pytest.mark.asyncio
async def test_postgres_state_errors(clean_model: None, model_postgres: ModelPostgres) -> None:
    backend = await postgres_backend(model_postgres.app_factory, model_postgres.admin_factory)
    uow = PostgresModelUnitOfWork(model_postgres.app_factory)
    prepared = make_invocation(UUID(int=7))
    async with uow(CALLER_A) as tx:
        with pytest.raises(InvocationStateError):
            await tx.invocations.complete(succeeded(prepared))
        await tx.invocations.insert(prepared)
    async with uow(CALLER_A) as tx:
        await tx.invocations.complete(succeeded(prepared))
        assert await tx.invocations.get(CALLER_A, prepared.invocation_id) == succeeded(prepared)
    async with uow(CALLER_A) as tx:
        with pytest.raises(IdempotencyStateError):
            await tx.idempotency.put(CALLER_A, completed(now=backend.now))
        await tx.idempotency.put(CALLER_A, in_progress(now=backend.now))
        await tx.idempotency.put(CALLER_A, completed(now=backend.now))
    assert await backend.count("model_idempotency") == 1


@pytest.mark.asyncio
async def test_in_memory_transaction_semantics() -> None:
    uow = InMemoryModelUnitOfWork(clock=FixedClock())
    with pytest.raises(IntegrityError):
        async with uow(CALLER_A) as first, uow(CALLER_A) as second:
            await first.registry.insert_model(make_model())
            await second.registry.insert_model(make_model())
    with pytest.raises(IntegrityError):
        async with uow(CALLER_A) as tx:
            await tx.registry.insert_model(make_model())
            await tx.registry.insert_model(make_model())
    async with uow(CALLER_A) as tx:
        assert len(await tx.registry.list_models(CALLER_A)) == 1
        with pytest.raises(IntegrityError):
            await tx.registry.insert_model(make_model())
        with pytest.raises(DBAPIError):
            await tx.registry.insert_model(make_model("other"))
    async with uow(CALLER_A) as tx:
        assert [model.model_id for model in await tx.registry.list_models(CALLER_A)] == ["model-1"]
        assert (
            await tx.idempotency.get(
                CALLER_A, operation="chat", idempotency_key="k", principal_digest=DIGEST
            )
            is None
        )
    async with uow(CALLER_A) as tx:
        await tx.registry.insert_endpoint(make_endpoint())
        with pytest.raises(IntegrityError):
            await tx.registry.insert_endpoint(make_endpoint())


@pytest.mark.asyncio
async def test_app_clock_behind_database_fails_closed(
    clean_model: None, model_postgres: ModelPostgres
) -> None:
    """应用时钟落后数据库超过租约/保留期：expires_at 早于数据库写入的 created_at/completed_at，
    数据库 CHECK 拒绝写入（应用层把事务失败映射为 ModelUnavailable 503，fail closed）。"""

    uow = PostgresModelUnitOfWork(model_postgres.app_factory)
    lagging = datetime.now(UTC) - timedelta(minutes=5)
    async with uow(CALLER_A) as tx:
        with pytest.raises(IntegrityError, match="model_idempotency_expiry_shape"):
            await tx.idempotency.put(CALLER_A, in_progress(now=lagging, lease=timedelta(minutes=1)))
    async with uow(CALLER_A) as tx:
        await tx.idempotency.put(CALLER_A, in_progress(now=datetime.now(UTC)))
        with pytest.raises(IntegrityError, match="model_idempotency_expiry_shape"):
            await tx.idempotency.put(CALLER_A, completed(now=datetime.now(UTC) - timedelta(days=2)))
    async with model_postgres.admin_factory() as session:
        remaining = await session.scalar(text("SELECT count(*) FROM model.model_idempotency"))
    assert remaining == 0
