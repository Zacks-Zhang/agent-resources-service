"""RegistryService：注册、route revision 发布（同事务幂等 + outbox）与目录隔离，双后端共用检查。"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping
from datetime import timedelta
from http import HTTPStatus
from typing import Any, cast

import pytest
from model.sync.runtime import ModelPostgres
from model.sync.test_model_application_units import (
    CALLER_A,
    CALLER_B,
    NOW,
    Rig,
    capabilities,
    memory_rig,
    postgres_rig,
    principal,
    publish_route,
    register_endpoint,
    register_model,
)

from ars.domains.model.application.commands import capabilities_mapping
from ars.domains.model.application.idempotency import request_hash
from ars.domains.model.application.route import UnsupportedProfile
from ars.domains.model.application.services import ApplicationModelServices
from ars.domains.model.domain.errors import (
    AliasNotFound,
    EndpointAlreadyExists,
    IdempotencyConflict,
    IdempotencyInProgress,
    IdempotencyKeyRequired,
    InvalidRequest,
    ModelAlreadyExists,
    ModelUnavailable,
    PermissionDenied,
)
from ars.domains.model.domain.events import (
    FORBIDDEN_PAYLOAD_KEYS,
    ROUTE_REVISION_PUBLISHED,
    model_event,
)
from ars.domains.model.domain.models import IdempotencyState, StoredResponse
from ars.domains.model.domain.scope import MODEL_CALLER_SCOPE
from ars.domains.model.ports import UnitOfWork

pytestmark = pytest.mark.asyncio
KEY = "registry-key-1"
SECOND_REVISION = 2
FORBIDDEN = ("base_url", "secret", "messages", "content", "input", "query", "documents")


class FailingEventsUnitOfWork:
    """在事件写入阶段失败的工作单元，用来证明业务写入与事件一起回滚。"""

    def __init__(self, inner: UnitOfWork, *, fail_on_call: int) -> None:
        self._inner = inner
        self._fail_on_call = fail_on_call
        self._calls = 0

    def __call__(self, scope):  # type: ignore[no-untyped-def]
        self._calls += 1
        if self._calls == self._fail_on_call:
            return _FailingSession(self._inner(scope))
        return self._inner(scope)


class _FailingSession:
    def __init__(self, session: Any) -> None:
        self._session = session

    async def __aenter__(self) -> _FailingSession:
        self._inner = await self._session.__aenter__()
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self._session.__aexit__(*args)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    @property
    def events(self) -> Any:
        return _FailingEvents(self._inner.events)


class _FailingEvents:
    def __init__(self, inner: Any) -> None:
        self._inner = inner

    async def append(self, draft: Any) -> int:
        raise RuntimeError("outbox unavailable")


def data_of(view: Mapping[str, object]) -> list[dict[str, object]]:
    data = view["data"]
    assert isinstance(data, list)
    return cast(list[dict[str, object]], data)


async def check_register_model_is_idempotent(rig: Rig) -> None:
    admin = principal()
    command = register_model()
    first = await rig.registry.register_model(admin, command=command, idempotency_key=KEY)
    assert first.status_code == HTTPStatus.CREATED and first.replayed is False
    assert first.body["model_id"] == "m1"
    assert "created_at" not in first.body
    replay = await rig.registry.register_model(admin, command=command, idempotency_key=KEY)
    assert (
        replay.status_code == HTTPStatus.CREATED
        and replay.replayed is True
        and replay.body == first.body
    )
    with pytest.raises(IdempotencyConflict):
        await rig.registry.register_model(
            admin, command=register_model("m1", chat=False), idempotency_key=KEY
        )
    with pytest.raises(ModelAlreadyExists):
        await rig.registry.register_model(admin, command=command, idempotency_key="another-key")
    assert await rig.count("models") == 1
    records = await rig.idempotency()
    assert [(item[0], item[1], item[2], item[3]) for item in records] == [
        ("model.register_model", KEY, "completed", 201)
    ]


async def check_register_endpoint_requires_model_and_https(rig: Rig) -> None:
    admin = principal()
    await rig.registry.register_model(admin, command=register_model(), idempotency_key="m")
    created = await rig.registry.register_endpoint(
        admin, command=register_endpoint(), idempotency_key="e"
    )
    assert created.status_code == HTTPStatus.CREATED
    assert set(created.body) == {
        "endpoint_id",
        "model_id",
        "provider_id",
        "provider_model_id",
        "data_region",
    }
    assert created.body["provider_id"] == "direct-model"
    assert "https://" not in str(created.body) and "env:" not in str(created.body)
    with pytest.raises(InvalidRequest):
        await rig.registry.register_endpoint(
            admin, command=register_endpoint("orphan", "missing"), idempotency_key="orphan"
        )
    with pytest.raises(EndpointAlreadyExists) as duplicate:
        await rig.registry.register_endpoint(
            admin, command=register_endpoint(), idempotency_key="duplicate-endpoint"
        )
    assert duplicate.value.status_code == HTTPStatus.CONFLICT
    assert duplicate.value.code == "endpoint_already_exists"
    assert await rig.count("model_endpoints") == 1


async def check_publish_route_allocates_revisions_and_emits_event(rig: Rig) -> None:
    admin = principal()
    await rig.registry.register_model(admin, command=register_model(), idempotency_key="m")
    for endpoint_id in ("e1", "e2"):
        await rig.registry.register_endpoint(
            admin, command=register_endpoint(endpoint_id), idempotency_key=endpoint_id
        )
    command = publish_route("m1", "e1", "e2")
    first = await rig.registry.publish_route(
        admin, alias="chat", command=command, idempotency_key="route-1"
    )
    assert first.status_code == HTTPStatus.CREATED
    assert first.body["alias"] == "chat" and first.body["revision"] == 1
    assert first.body["candidates"] == [
        {"endpoint_id": "e1", "weight": 1},
        {"endpoint_id": "e2", "weight": 1},
    ]
    replay = await rig.registry.publish_route(
        admin, alias="chat", command=command, idempotency_key="route-1"
    )
    assert replay.replayed is True and replay.body == first.body
    second = await rig.registry.publish_route(
        admin, alias="chat", command=publish_route("m1", "e2"), idempotency_key="route-2"
    )
    assert second.body["revision"] == SECOND_REVISION
    with pytest.raises(IdempotencyConflict):
        await rig.registry.publish_route(
            admin, alias="chat", command=publish_route("m1", "e1"), idempotency_key="route-1"
        )
    events = await rig.events()
    published = [item for item in events if item[0] == ROUTE_REVISION_PUBLISHED]
    assert [item[2] for item in published] == [1, 2]
    assert published[0][3] == {"alias": "chat", "revision": 1, "candidate_count": 2}
    assert published[0][1] == "alias:chat"
    assert await rig.count("route_revisions") == SECOND_REVISION
    listed = await rig.registry.list_models(principal(scopes=frozenset({MODEL_CALLER_SCOPE})))
    assert listed == {
        "object": "list",
        "data": [
            {
                "alias": "chat",
                "model_id": "m1",
                "route_revision": 2,
                "capabilities": capabilities_mapping(capabilities()),
            }
        ],
    }


async def check_publish_route_validates_references(rig: Rig) -> None:
    admin = principal()
    await rig.registry.register_model(admin, command=register_model(), idempotency_key="m")
    await rig.registry.register_model(admin, command=register_model("m2"), idempotency_key="m2")
    await rig.registry.register_endpoint(
        admin, command=register_endpoint("e1", "m2"), idempotency_key="e1"
    )
    with pytest.raises(InvalidRequest):
        await rig.registry.publish_route(
            admin,
            alias="chat",
            command=publish_route("m1", "missing"),
            idempotency_key="r-missing",
        )
    with pytest.raises(InvalidRequest):
        await rig.registry.publish_route(
            admin, alias="chat", command=publish_route("m1", "e1"), idempotency_key="r-model"
        )
    with pytest.raises(InvalidRequest):
        await rig.registry.publish_route(
            admin, alias="chat", command=publish_route("missing", "e1"), idempotency_key="r-none"
        )
    assert await rig.count("route_revisions") == 0
    assert await rig.count("model_aliases") == 0
    assert [item for item in await rig.idempotency() if item[0] == "model.publish_route"] == []
    await rig.registry.publish_route(
        admin, alias="chat", command=publish_route("m2", "e1"), idempotency_key="r-ok"
    )
    await rig.registry.register_endpoint(
        admin, command=register_endpoint("e-m1", "m1"), idempotency_key="e-m1"
    )
    with pytest.raises(InvalidRequest):
        await rig.registry.publish_route(
            admin,
            alias="chat",
            command=publish_route("m1", "e-m1"),
            idempotency_key="r-rebind",
        )
    with pytest.raises(InvalidRequest) as abroad:
        await rig.registry.publish_route(
            admin,
            alias="eu",
            command=publish_route("m2", "e1", data_region="eu"),
            idempotency_key="r-region",
        )
    assert abroad.value.details == {"endpoint_id": "e1", "data_region": "eu"}
    assert await rig.count("route_revisions") == 1


async def check_registry_requires_key_scope_and_format(rig: Rig) -> None:
    with pytest.raises(IdempotencyKeyRequired):
        await rig.registry.register_model(
            principal(),
            command=register_model(),
            idempotency_key=cast(Any, None),
        )
    with pytest.raises(InvalidRequest):
        await rig.registry.register_model(
            principal(), command=register_model(), idempotency_key="bad key"
        )
    with pytest.raises(PermissionDenied):
        await rig.registry.register_model(
            principal(scopes=frozenset({MODEL_CALLER_SCOPE})),
            command=register_model(),
            idempotency_key=KEY,
        )
    with pytest.raises(PermissionDenied):
        await rig.registry.list_models(principal(scopes=frozenset({"other"})))
    assert await rig.count("models") == 0
    assert await rig.idempotency() == []


async def check_catalog_is_isolated_per_caller(rig: Rig) -> None:
    await rig.publish("chat", "e1", model_id="m1")
    await rig.publish("chat", "e1", model_id="m2", caller=CALLER_B, chat=False, embedding=True)
    caller = principal(scopes=frozenset({MODEL_CALLER_SCOPE}))
    other = principal(caller=CALLER_B, scopes=frozenset({MODEL_CALLER_SCOPE}))
    mine = data_of(await rig.registry.list_models(caller))
    theirs = data_of(await rig.registry.list_models(other))
    assert [item["model_id"] for item in mine] == ["m1"]
    assert [item["model_id"] for item in theirs] == ["m2"]
    capabilities = await rig.registry.capabilities(caller, alias="chat")
    assert capabilities["model_id"] == "m1"
    assert capabilities["route_revision"] == 1
    assert capabilities["profiles"] == ["chat_completions"]
    assert capabilities["execution_modes"] == ["sync"]
    assert capabilities["stream"] is False
    assert capabilities["responses"] is False and capabilities["batches"] is False
    assert capabilities["limits"] == {"max_context_tokens": 4096, "max_output_tokens": 512}
    assert (await rig.registry.capabilities(other, alias="chat"))["profiles"] == ["embeddings"]
    with pytest.raises(AliasNotFound):
        await rig.registry.capabilities(caller, alias="missing")
    with pytest.raises(AliasNotFound):
        await rig.registry.capabilities(caller, alias="rank")


async def check_publish_rollback_leaves_nothing(rig: Rig) -> None:
    admin = principal()
    await rig.registry.register_model(admin, command=register_model(), idempotency_key="m")
    await rig.registry.register_endpoint(admin, command=register_endpoint(), idempotency_key="e")
    failing = ApplicationModelServices(
        uow=FailingEventsUnitOfWork(rig.uow, fail_on_call=1),
        clock=rig.clock,
        provider=rig.provider,
        admission=rig.services.invocations.admission,
        circuit=rig.services.invocations.circuit,
    )
    with pytest.raises(ModelUnavailable):
        await failing.registry.publish_route(
            admin, alias="chat", command=publish_route("m1", "e1"), idempotency_key="route"
        )
    assert await rig.count("route_revisions") == 0
    assert await rig.count("model_aliases") == 0
    assert await rig.count("model_events") == 0
    assert [item for item in await rig.idempotency() if item[0] == "model.publish_route"] == []


async def check_openai_models_filter_profiles(rig: Rig) -> None:
    await rig.publish("chat", "e1", model_id="m1")
    await rig.publish("embed", "e2", model_id="m2", chat=False, embedding=True)
    caller = principal(scopes=frozenset({MODEL_CALLER_SCOPE}))
    union = data_of(await rig.invocations.list_openai_models(caller, profile=None))
    only = data_of(await rig.invocations.list_openai_models(caller, profile="embeddings"))
    assert [item["id"] for item in union] == ["chat", "embed"]
    assert [item["id"] for item in only] == ["embed"]
    assert only[0]["owned_by"] == "ars"
    with pytest.raises(UnsupportedProfile):
        await rig.invocations.list_openai_models(caller, profile="responses")


CHECKS: tuple[Callable[[Rig], Awaitable[None]], ...] = (
    check_register_model_is_idempotent,
    check_register_endpoint_requires_model_and_https,
    check_publish_route_allocates_revisions_and_emits_event,
    check_publish_route_validates_references,
    check_registry_requires_key_scope_and_format,
    check_catalog_is_isolated_per_caller,
    check_publish_rollback_leaves_nothing,
    check_openai_models_filter_profiles,
)


@pytest.mark.parametrize("check", CHECKS, ids=lambda item: item.__name__)
async def test_in_memory_registry(check: Callable[[Rig], Awaitable[None]]) -> None:
    await check(await memory_rig())


@pytest.mark.parametrize("check", CHECKS, ids=lambda item: item.__name__)
async def test_postgres_registry(
    check: Callable[[Rig], Awaitable[None]],
    clean_model: None,
    model_postgres: ModelPostgres,
) -> None:
    await check(postgres_rig(model_postgres))


async def test_in_progress_registry_record_conflicts_and_expires() -> None:
    rig = await memory_rig()
    admin = principal()
    command = register_model()
    async with rig.uow(CALLER_A) as tx:
        await tx.idempotency.put(
            CALLER_A,
            StoredResponse(
                operation="model.register_model",
                idempotency_key=KEY,
                request_hash=request_hash("model.register_model", command.request_mapping()),
                principal_digest=admin.principal_digest,
                state=IdempotencyState.IN_PROGRESS,
                http_status=None,
                response_headers={},
                response_body=b"",
                response_digest=None,
                expires_at=rig.clock.now() + timedelta(minutes=5),
            ),
        )
    with pytest.raises(IdempotencyInProgress):
        await rig.registry.register_model(admin, command=command, idempotency_key=KEY)
    assert await rig.count("models") == 0
    rig.clock.advance(600)
    created = await rig.registry.register_model(admin, command=command, idempotency_key=KEY)
    assert created.status_code == HTTPStatus.CREATED and created.replayed is False
    assert await rig.count("models") == 1


def test_event_payloads_never_carry_bodies() -> None:
    assert FORBIDDEN_PAYLOAD_KEYS.issuperset(FORBIDDEN)
    with pytest.raises(ValueError):
        model_event(
            CALLER_A,
            "alias:chat",
            ROUTE_REVISION_PUBLISHED,
            {"alias": "chat", "revision": 1, "candidate_count": 1, "messages": ["x"]},
            occurred_at=NOW,
        )
