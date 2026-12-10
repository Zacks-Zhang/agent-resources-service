"""内存与 PostgreSQL 实现共享同一契约：注册表、路由发布、调用、幂等、outbox 与回滚。"""

from __future__ import annotations

import asyncio
from dataclasses import replace
from datetime import UTC, datetime
from uuid import UUID

import pytest
from model.sync.infra_support import (
    BODY,
    CALLER_A,
    CALLER_B,
    DIGEST_A,
    Backend,
    completed,
    failed,
    in_progress,
    make_endpoint,
    make_invocation,
    make_model,
    make_publication,
    memory_backend,
    postgres_backend,
    succeeded,
)
from model.sync.runtime import ModelPostgres
from sqlalchemy.exc import DBAPIError, IntegrityError

from ars.domains.model.domain.errors import CallerScopeMismatch, InvocationStateError
from ars.domains.model.domain.events import INVOCATION_STARTED, model_event
from ars.domains.model.domain.models import IdempotencyState, StoredResponse
from ars.domains.model.infrastructure import AliasModelMismatch, IdempotencyStateError
from ars.kernel.events.models import Aggregate, EventDraft

KEY = {"operation": "chat", "idempotency_key": "key-1", "principal_digest": DIGEST_A}
SECOND = 2
THIRD = 3
pytestmark = pytest.mark.asyncio


async def check_registry_round_trip(backend: Backend) -> None:
    model = make_model()
    endpoint = make_endpoint()
    async with backend.open(CALLER_A) as tx:
        await tx.registry.insert_model(model)
        await tx.registry.insert_endpoint(endpoint)
        assert await tx.registry.get_model(CALLER_A, "model-1") == model
        assert await tx.registry.get_model(CALLER_A, "missing") is None
        assert await tx.registry.list_models(CALLER_A) == (model,)
        assert await tx.registry.get_endpoint(CALLER_A, "endpoint-1") == endpoint
        assert await tx.registry.list_endpoints(CALLER_A) == (endpoint,)
        assert await tx.registry.get_alias(CALLER_A, "alias-1") is None
        assert await tx.registry.list_aliases(CALLER_A) == ()


async def check_registry_rejects_duplicates_and_orphans(backend: Backend) -> None:
    async with backend.open(CALLER_A) as tx:
        await tx.registry.insert_model(make_model())
    async with backend.open(CALLER_A) as tx:
        with pytest.raises(IntegrityError):
            await tx.registry.insert_model(make_model())
        with pytest.raises(DBAPIError):
            await tx.registry.list_models(CALLER_A)
    async with backend.open(CALLER_A) as tx:
        with pytest.raises(IntegrityError):
            await tx.registry.insert_endpoint(make_endpoint(model_id="missing-model"))
    async with backend.open(CALLER_A) as tx:
        with pytest.raises(IntegrityError):
            await tx.registry.publish_route(CALLER_A, make_publication(model_id="missing-model"))
    assert await backend.count("models") == 1
    assert await backend.count("model_endpoints") == 0
    assert await backend.count("model_aliases") == 0


async def check_registry_isolates_callers(backend: Backend) -> None:
    async with backend.open(CALLER_A) as tx:
        await tx.registry.insert_model(make_model())
        await tx.registry.insert_endpoint(make_endpoint())
    async with backend.open(CALLER_B) as tx:
        assert await tx.registry.get_model(CALLER_B, "model-1") is None
        assert await tx.registry.list_models(CALLER_B) == ()
        assert await tx.registry.get_endpoint(CALLER_B, "endpoint-1") is None
        assert await tx.registry.list_endpoints(CALLER_B) == ()


async def check_route_publication_allocates_revisions(backend: Backend) -> None:
    async with backend.open(CALLER_A) as tx:
        await tx.registry.insert_model(make_model())
        await tx.registry.insert_endpoint(make_endpoint())
        await tx.registry.insert_endpoint(make_endpoint("endpoint-2"))
        first = await tx.registry.publish_route(CALLER_A, make_publication())
        second = await tx.registry.publish_route(
            CALLER_A, make_publication(endpoint_id="endpoint-2")
        )
    assert (first.revision, second.revision) == (1, 2)
    async with backend.open(CALLER_A) as tx:
        alias = await tx.registry.get_alias(CALLER_A, "alias-1")
        assert alias is not None and alias.current_revision == SECOND
        assert await tx.registry.list_aliases(CALLER_A) == (alias,)
        assert await tx.registry.get_route_revision(CALLER_A, "alias-1", 1) == first
        assert await tx.registry.get_route_revision(CALLER_A, "alias-1", 2) == second
        assert await tx.registry.get_route_revision(CALLER_A, "alias-1", 3) is None
        with pytest.raises(CallerScopeMismatch):
            await tx.registry.get_route_revision(CALLER_B, "alias-1", 1)


async def check_route_publication_guards(backend: Backend) -> None:
    async with backend.open(CALLER_A) as tx:
        await tx.registry.insert_model(make_model())
        await tx.registry.insert_model(make_model("model-2"))
        await tx.registry.insert_endpoint(make_endpoint())
        await tx.registry.publish_route(CALLER_A, make_publication())
        with pytest.raises(AliasModelMismatch):
            await tx.registry.publish_route(CALLER_A, make_publication(model_id="model-2"))
        with pytest.raises(RuntimeError, match="boom"):
            raise RuntimeError("boom")


async def check_rollback_leaves_nothing(backend: Backend) -> None:
    async with backend.open(CALLER_A) as tx:
        await tx.registry.insert_model(make_model())
    with pytest.raises(RuntimeError, match="boom"):
        async with backend.open(CALLER_A) as tx:
            await tx.registry.insert_endpoint(make_endpoint())
            await tx.registry.publish_route(CALLER_A, make_publication())
            await tx.invocations.insert(make_invocation(UUID(int=7)))
            await tx.idempotency.put(CALLER_A, in_progress(now=backend.now))
            await tx.events.append(draft("alias:a", event_id="e1"))
            raise RuntimeError("boom")
    for table in (
        "model_endpoints",
        "model_aliases",
        "route_revisions",
        "model_invocations",
        "model_idempotency",
        "model_events",
    ):
        assert await backend.count(table) == 0, table
    assert await backend.count("models") == 1


async def check_route_publication_serializes_concurrent_publishers(backend: Backend) -> None:
    async with backend.open(CALLER_A) as tx:
        await tx.registry.insert_model(make_model())
        await tx.registry.insert_endpoint(make_endpoint())

    async def publish() -> int:
        async with backend.open(CALLER_A) as tx:
            revision = await tx.registry.publish_route(CALLER_A, make_publication())
            return revision.revision

    revisions = await asyncio.gather(publish(), publish(), publish())
    assert sorted(revisions) == [1, SECOND, THIRD]
    async with backend.open(CALLER_A) as tx:
        alias = await tx.registry.get_alias(CALLER_A, "alias-1")
    assert alias is not None and alias.current_revision == THIRD


async def check_invocation_lifecycle(backend: Backend) -> None:
    invocation_id = UUID(int=7)
    prepared = make_invocation(invocation_id)
    async with backend.open(CALLER_A) as tx:
        with pytest.raises(ValueError):
            await tx.invocations.insert(succeeded(prepared))
        await tx.invocations.insert(prepared)
        assert await tx.invocations.get(CALLER_A, invocation_id) == prepared
        with pytest.raises(CallerScopeMismatch):
            await tx.invocations.get(CALLER_B, invocation_id)
        with pytest.raises(ValueError):
            await tx.invocations.complete(prepared)
        await tx.invocations.complete(succeeded(prepared))
        with pytest.raises(InvocationStateError):
            await tx.invocations.complete(failed(prepared))
    async with backend.open(CALLER_A) as tx:
        assert await tx.invocations.get(CALLER_A, invocation_id) == succeeded(prepared)
        with pytest.raises(IntegrityError):
            await tx.invocations.insert(prepared)
    assert await backend.count("model_invocations") == 1


async def check_idempotency_lifecycle(backend: Backend) -> None:
    async with backend.open(CALLER_A) as tx:
        await tx.idempotency.lock(CALLER_A, **KEY)
        assert await tx.idempotency.get(CALLER_A, **KEY) is None
        await tx.idempotency.put(CALLER_A, in_progress(now=backend.now))
        assert await tx.idempotency.get(CALLER_A, **KEY) == in_progress(now=backend.now)
        with pytest.raises(CallerScopeMismatch):
            await tx.idempotency.get(CALLER_B, **KEY)
    async with backend.open(CALLER_A) as tx:
        stored = await tx.idempotency.get(CALLER_A, **KEY)
        assert stored is not None and stored.state is IdempotencyState.IN_PROGRESS
        with pytest.raises(IdempotencyStateError):
            await tx.idempotency.put(CALLER_A, completed("other-key", now=backend.now))
        with pytest.raises(IdempotencyStateError):
            await tx.idempotency.put(
                CALLER_A, replace(completed(now=backend.now), request_hash=DIGEST_A)
            )
        await tx.idempotency.put(
            CALLER_A,
            replace(
                completed(now=backend.now),
                response_headers={"content-type": "application/json", "x-drop": "1"},
            ),
        )
        with pytest.raises(IdempotencyStateError):
            await tx.idempotency.put(CALLER_A, completed(now=backend.now))
    async with backend.open(CALLER_A) as tx:
        replay = await tx.idempotency.get(CALLER_A, **KEY)
        assert replay is not None
        assert replay.state is IdempotencyState.COMPLETED
        assert (replay.http_status, replay.response_body) == (200, BODY)
        assert replay.response_headers == {"content-type": "application/json"}
        assert replay.response_digest is not None
        with pytest.raises(IntegrityError):
            await tx.idempotency.put(CALLER_A, in_progress(now=backend.now))
    assert await backend.count("model_idempotency") == 1


async def check_idempotency_expiry(backend: Backend) -> None:
    async with backend.open(CALLER_A) as tx:
        await tx.idempotency.put(CALLER_A, in_progress(now=backend.now))
    await backend.expire_idempotency()
    async with backend.open(CALLER_A) as tx:
        assert await tx.idempotency.get(CALLER_A, **KEY) is None
    assert await backend.count("model_idempotency") == 0
    async with backend.open(CALLER_A) as tx:
        await tx.idempotency.put(CALLER_A, in_progress(now=backend.now))
        await tx.idempotency.put(CALLER_A, completed(now=backend.now))
    await backend.expire_idempotency()
    async with backend.open(CALLER_A) as tx:
        assert await tx.idempotency.get(CALLER_A, **KEY) is None
        await tx.idempotency.put(CALLER_A, in_progress(now=backend.now))
    assert await backend.count("model_idempotency") == 1


WAIT_SECONDS = 5.0


async def check_idempotency_lock_serializes_same_key(backend: Backend) -> None:
    started = asyncio.Event()
    release = asyncio.Event()

    async def first() -> None:
        async with backend.open(CALLER_A) as tx:
            await tx.idempotency.lock(CALLER_A, **KEY)
            await tx.idempotency.put(CALLER_A, in_progress(now=backend.now))
            started.set()
            await release.wait()

    async def second() -> StoredResponse | None:
        await started.wait()
        async with backend.open(CALLER_A) as tx:
            await tx.idempotency.lock(CALLER_A, **KEY)
            return await tx.idempotency.get(CALLER_A, **KEY)

    first_task = asyncio.create_task(first())
    second_task = asyncio.create_task(second())
    try:
        await asyncio.wait_for(started.wait(), timeout=WAIT_SECONDS)
    except TimeoutError:
        first_task.cancel()
        second_task.cancel()
        outcome = (await asyncio.gather(first_task, return_exceptions=True))[0]
        raise AssertionError(
            f"[{backend.name}] first() did not reach its in-progress put within "
            f"{WAIT_SECONDS}s; first() outcome: {outcome!r}"
        ) from None
    await asyncio.sleep(0.05)
    assert not second_task.done()
    release.set()
    replay = await asyncio.wait_for(second_task, timeout=WAIT_SECONDS)
    await asyncio.wait_for(first_task, timeout=WAIT_SECONDS)
    assert replay is not None and replay.state is IdempotencyState.IN_PROGRESS


def draft(aggregate_id: str, *, event_id: str, caller=CALLER_A) -> EventDraft:
    base = model_event(caller, aggregate_id, INVOCATION_STARTED, {}, occurred_at=datetime.now(UTC))
    return replace(base, event_id=event_id)


async def check_outbox_sequences_and_rollback(backend: Backend) -> None:
    async with backend.open(CALLER_A) as tx:
        assert await tx.events.append(draft("alias:a", event_id="e1")) == 1
        assert await tx.events.append(draft("alias:a", event_id="e2")) == SECOND
        assert await tx.events.append(draft("invocation:1", event_id="e3")) == 1
        with pytest.raises(ValueError):
            await tx.events.append(
                EventDraft(
                    aggregate=Aggregate(
                        domain="mcp", tenant_id="tenant-1", caller_id="caller-a", aggregate_id="x"
                    ),
                    event_id="e9",
                    event_type="mcp.x",
                    occurred_at=datetime.now(UTC),
                    schema_version="1.0.0",
                    trace_id="a" * 32,
                    payload={},
                )
            )
        with pytest.raises(CallerScopeMismatch):
            await tx.events.append(draft("alias:a", event_id="e8", caller=CALLER_B))
    expected = {
        (INVOCATION_STARTED, "alias:a"): (1, SECOND),
        (INVOCATION_STARTED, "invocation:1"): (1,),
    }
    assert await backend.events() == expected
    async with backend.open(CALLER_A) as tx:
        with pytest.raises(IntegrityError):
            await tx.events.append(draft("alias:a", event_id="e1"))
    with pytest.raises(RuntimeError, match="boom"):
        async with backend.open(CALLER_A) as tx:
            await tx.events.append(draft("alias:a", event_id="e5"))
            raise RuntimeError("boom")
    assert await backend.events() == expected


async def check_session_rejects_scope_mismatch(backend: Backend) -> None:
    async with backend.open(CALLER_A) as tx:
        with pytest.raises(CallerScopeMismatch):
            await tx.registry.list_models(CALLER_B)
        with pytest.raises(CallerScopeMismatch):
            await tx.idempotency.lock(CALLER_B, **KEY)


CHECKS = (
    check_registry_round_trip,
    check_registry_rejects_duplicates_and_orphans,
    check_registry_isolates_callers,
    check_route_publication_allocates_revisions,
    check_route_publication_guards,
    check_rollback_leaves_nothing,
    check_route_publication_serializes_concurrent_publishers,
    check_invocation_lifecycle,
    check_idempotency_lifecycle,
    check_idempotency_expiry,
    check_idempotency_lock_serializes_same_key,
    check_outbox_sequences_and_rollback,
    check_session_rejects_scope_mismatch,
)


@pytest.mark.parametrize("check", CHECKS, ids=lambda item: item.__name__)
async def test_in_memory_satisfies_contract(check) -> None:
    await check(memory_backend())


@pytest.mark.parametrize("check", CHECKS, ids=lambda item: item.__name__)
async def test_postgres_satisfies_contract(
    check, clean_model: None, model_postgres: ModelPostgres
) -> None:
    backend = await postgres_backend(model_postgres.app_factory, model_postgres.admin_factory)
    await check(backend)
