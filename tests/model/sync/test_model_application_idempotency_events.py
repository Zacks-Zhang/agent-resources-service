"""幂等重放、冲突、租约与保留期、键空间隔离，以及事件 payload 不含正文。"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from datetime import timedelta
from http import HTTPStatus

import pytest
from model.sync.runtime import ModelPostgres
from model.sync.test_model_application_units import (
    CALLER_A,
    CALLER_B,
    CHAT_RESULT,
    NOW,
    Rig,
    chat_command,
    harness,
    memory_rig,
    postgres_rig,
    principal,
)

from ars.domains.model.application.idempotency import request_hash
from ars.domains.model.domain.errors import (
    IdempotencyConflict,
    IdempotencyInProgress,
    IdempotencyKeyRequired,
)
from ars.domains.model.domain.events import (
    FORBIDDEN_PAYLOAD_KEYS,
    INVOCATION_COMPLETED,
    INVOCATION_FAILED,
    INVOCATION_STARTED,
)
from ars.domains.model.domain.models import IdempotencyState, StoredResponse
from ars.domains.model.providers.spi import ChatResult, Usage

pytestmark = pytest.mark.asyncio
CHAT = "model.chat_completions"
OPENAI_CHAT = "openai:chat_completions"
RETENTION_HOURS = 24
LEASE_SECONDS = 60


def chat_key(index: int) -> str:
    return f"chat-key-{index}"


async def check_replay_returns_original_bytes_without_upstream(rig: Rig) -> None:
    await rig.publish("chat", "e1")
    caller = principal()
    command = chat_command()
    first = await rig.invocations.chat(
        caller, command=command, idempotency_key=chat_key(1), renderer=rig.renderer
    )
    second = await rig.invocations.chat(
        caller, command=command, idempotency_key=chat_key(1), renderer=rig.renderer
    )
    assert first.replayed is False and second.replayed is True
    assert (second.status_code, second.body, dict(second.headers)) == (
        first.status_code,
        first.body,
        dict(first.headers),
    )
    assert rig.provider.calls == ["e1"]
    assert len(await rig.invocation_rows()) == 1
    events = [item for item in await rig.events() if item[1].startswith("invocation:")]
    assert [(item[0], item[2]) for item in events] == [
        (INVOCATION_STARTED, 1),
        (INVOCATION_COMPLETED, 2),
    ]
    records = [item for item in await rig.idempotency() if item[1] == chat_key(1)]
    assert [(item[2], item[3], item[4]) for item in records] == [
        ("completed", HTTPStatus.OK, first.body)
    ]


async def check_conflicting_body_is_rejected_without_upstream(rig: Rig) -> None:
    await rig.publish("chat", "e1")
    caller = principal()
    await rig.invocations.chat(
        caller,
        command=chat_command(),
        idempotency_key=chat_key(2),
        renderer=rig.renderer,
    )
    with pytest.raises(IdempotencyConflict):
        await rig.invocations.chat(
            caller,
            command=chat_command(temperature=0.5),
            idempotency_key=chat_key(2),
            renderer=rig.renderer,
        )
    assert rig.provider.calls == ["e1"]
    assert len(await rig.invocation_rows()) == 1


async def check_in_progress_record_blocks_second_call(rig: Rig) -> None:
    await rig.publish("chat", "e1")
    caller = principal()
    command = chat_command()
    async with rig.uow(CALLER_A) as tx:
        await tx.idempotency.put(
            CALLER_A,
            StoredResponse(
                operation=CHAT,
                idempotency_key=chat_key(3),
                request_hash=request_hash(CHAT, command.request_mapping()),
                principal_digest=caller.principal_digest,
                state=IdempotencyState.IN_PROGRESS,
                http_status=None,
                response_headers={},
                response_body=b"",
                response_digest=None,
                expires_at=rig.clock.now() + timedelta(seconds=LEASE_SECONDS),
            ),
        )
    with pytest.raises(IdempotencyInProgress):
        await rig.invocations.chat(
            caller, command=command, idempotency_key=chat_key(3), renderer=rig.renderer
        )
    assert rig.provider.calls == []
    assert await rig.count("model_invocations") == 0


async def check_key_space_is_isolated_per_caller_and_credential(rig: Rig) -> None:
    await rig.publish("chat", "e1")
    await rig.publish("chat", "e1", caller=CALLER_B)
    first = await rig.invocations.chat(
        principal(), command=chat_command(), idempotency_key="shared", renderer=rig.renderer
    )
    other = await rig.invocations.chat(
        principal(caller=CALLER_B),
        command=chat_command(),
        idempotency_key="shared",
        renderer=rig.renderer,
    )
    rotated = await rig.invocations.chat(
        principal(digest="sha256:" + "c" * 64),
        command=chat_command(),
        idempotency_key="shared",
        renderer=rig.renderer,
    )
    assert [item.replayed for item in (first, other, rotated)] == [False, False, False]
    assert rig.provider.calls == ["e1", "e1", "e1"]
    records = [item for item in await rig.idempotency() if item[1] == "shared"]
    assert len(records) == len({CALLER_A.key, CALLER_B.key}) + 1
    assert all(item[2] == "completed" for item in records)


async def check_event_payloads_carry_no_bodies(rig: Rig) -> None:
    await rig.publish("chat", "e1")
    rig.provider.scripts["e1"] = ChatResult(
        content="secret content",
        finish_reason="stop",
        usage=Usage.unknown(),
        provider_request_id="req-x",
        provider_model="upstream-chat",
    )
    caller = principal()
    await rig.invocations.chat(
        caller,
        command=chat_command(user="audit-me"),
        idempotency_key="events",
        renderer=rig.renderer,
    )
    rig.provider.scripts["e1"] = LookupError("not a provider error")
    broken = await rig.invocations.chat(
        caller, command=chat_command(), idempotency_key="broken", renderer=rig.renderer
    )
    assert broken.status_code == HTTPStatus.SERVICE_UNAVAILABLE
    events = await rig.events()
    texts = [json.dumps(item[3], default=str) for item in events]
    assert all(FORBIDDEN_PAYLOAD_KEYS.isdisjoint(item[3]) for item in events), texts
    assert all("secret content" not in text and "audit-me" not in text for text in texts)
    started = [item for item in events if item[0] == INVOCATION_STARTED]
    completed = [item for item in events if item[0] == INVOCATION_COMPLETED]
    failed = [item for item in events if item[0] == INVOCATION_FAILED]
    assert len(started) == len(completed) + len(failed)
    assert len(completed) == 1 and len(failed) == 1
    assert completed[0][3]["usage_known"] is False
    assert failed[0][3]["error_code"] == "model_unavailable"
    assert all(item[1].startswith("invocation:") for item in started + completed + failed)


CHECKS: tuple[Callable[[Rig], Awaitable[None]], ...] = (
    check_replay_returns_original_bytes_without_upstream,
    check_conflicting_body_is_rejected_without_upstream,
    check_in_progress_record_blocks_second_call,
    check_key_space_is_isolated_per_caller_and_credential,
    check_event_payloads_carry_no_bodies,
)


@pytest.mark.parametrize("check", CHECKS, ids=lambda item: item.__name__)
async def test_in_memory_idempotency(check: Callable[[Rig], Awaitable[None]]) -> None:
    await check(await memory_rig())


@pytest.mark.parametrize("check", CHECKS, ids=lambda item: item.__name__)
async def test_postgres_idempotency(
    check: Callable[[Rig], Awaitable[None]],
    clean_model: None,
    model_postgres: ModelPostgres,
) -> None:
    await check(postgres_rig(model_postgres))


async def test_expired_in_progress_lease_allows_a_new_call() -> None:
    rig = harness()
    await rig.publish("chat", "e1")
    caller = principal()
    command = chat_command()
    async with rig.uow(CALLER_A) as tx:
        await tx.idempotency.put(
            CALLER_A,
            StoredResponse(
                operation=CHAT,
                idempotency_key="stale",
                request_hash=request_hash(CHAT, command.request_mapping()),
                principal_digest=caller.principal_digest,
                state=IdempotencyState.IN_PROGRESS,
                http_status=None,
                response_headers={},
                response_body=b"",
                response_digest=None,
                expires_at=rig.clock.now() + timedelta(seconds=LEASE_SECONDS),
            ),
        )
    rig.clock.advance(LEASE_SECONDS + 1)
    fresh = await rig.invocations.chat(
        caller, command=command, idempotency_key="stale", renderer=rig.renderer
    )
    assert fresh.replayed is False and rig.provider.calls == ["e1"]
    assert [
        item.state.value for item in rig.idempotency_records() if item.idempotency_key == "stale"
    ] == ["completed"]


async def test_completed_record_is_kept_for_24_hours_then_expires() -> None:
    rig = harness()
    await rig.publish("chat", "e1")
    caller = principal()
    await rig.invocations.chat(
        caller, command=chat_command(), idempotency_key="retention", renderer=rig.renderer
    )
    stored = [item for item in rig.idempotency_records() if item.idempotency_key == "retention"][0]
    assert stored.expires_at == NOW + timedelta(hours=RETENTION_HOURS)
    rig.clock.advance(timedelta(hours=RETENTION_HOURS, seconds=-1).total_seconds())
    replayed = await rig.invocations.chat(
        caller, command=chat_command(), idempotency_key="retention", renderer=rig.renderer
    )
    assert replayed.replayed is True and rig.provider.calls == ["e1"]
    rig.clock.advance(2)
    renewed = await rig.invocations.chat(
        caller, command=chat_command(), idempotency_key="retention", renderer=rig.renderer
    )
    assert renewed.replayed is False and rig.provider.calls == ["e1", "e1"]
    assert len(rig.invocations_of(CHAT)) == len(rig.provider.calls)


async def test_in_progress_lease_and_error_replay() -> None:
    rig = harness()
    await rig.publish("chat", "e1")
    seen: list[list[StoredResponse]] = []
    rig.provider.on_call = lambda: seen.append(
        [item for item in rig.idempotency_records() if item.idempotency_key == "error"]
    )
    caller = principal()
    first = await rig.invocations.chat(
        caller, command=chat_command(), idempotency_key="error", renderer=rig.renderer
    )
    assert first.status_code == HTTPStatus.OK
    in_progress = seen[0][0]
    assert in_progress.state is IdempotencyState.IN_PROGRESS
    assert in_progress.expires_at == NOW + timedelta(seconds=LEASE_SECONDS)
    records = [item for item in rig.idempotency_records() if item.idempotency_key == "error"]
    assert records[0].state.value == "completed"
    assert records[0].expires_at == NOW + timedelta(hours=RETENTION_HOURS)
    assert records[0].response_body == first.body

    rig.provider.scripts["e1"] = LookupError("boom")
    failed = await rig.invocations.chat(
        caller, command=chat_command(), idempotency_key="failed", renderer=rig.renderer
    )
    assert failed.status_code == HTTPStatus.SERVICE_UNAVAILABLE
    replayed = await rig.invocations.chat(
        caller, command=chat_command(), idempotency_key="failed", renderer=rig.renderer
    )
    assert replayed.replayed is True and replayed.body == failed.body
    assert rig.provider.calls == ["e1", "e1"]
    assert [item.event_type for item, _ in rig.uow.events()].count(INVOCATION_FAILED) == 1


async def test_openai_without_key_does_not_require_one() -> None:
    rig = harness()
    await rig.publish("chat", "e1")
    with pytest.raises(IdempotencyKeyRequired):
        await rig.invocations.chat(
            principal(), command=chat_command(), idempotency_key=None, renderer=rig.renderer
        )
    result = await rig.invocations.chat(
        principal(),
        command=chat_command(),
        idempotency_key=None,
        renderer=rig.renderer,
        request_mapping={"model": "chat"},
    )
    assert result.status_code == HTTPStatus.OK
    assert rig.invocations_of(OPENAI_CHAT)[0].request_hash == request_hash(
        OPENAI_CHAT, {"model": "chat"}
    )


def test_fake_result_is_known_usage() -> None:
    assert CHAT_RESULT.usage.known is True
