"""Feature: MCP capability view signing key trust（真实 PostgreSQL）。"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest
from bdd_support import (
    NOW,
    CapabilityStack,
    FakeDiscovery,
    LoopRunner,
    binding,
    discovered,
    key_pair,
)
from capability_support import SnapshotSpec, make_mapping, make_snapshot
from mcp.capability.runtime import McpPostgres
from pytest_bdd import given, then, when
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker

from ars.domains.mcp.application.keys import KeyRegistration
from ars.domains.mcp.application.trust_epoch import (
    CursorValidator,
    KeyBoundCache,
    TrustEpochRegistry,
)
from ars.domains.mcp.domain.errors import (
    CapabilityViewChanged,
    KeyEventGap,
    SigningKeyTransitionInvalid,
    SigningKeyUnusable,
)
from ars.domains.mcp.domain.keys import KeyState, SigningKey, can_sign
from ars.domains.mcp.domain.scope import CallerScope
from ars.domains.mcp.domain.signing import JwsSnapshotSigner, envelope_payload, verify_envelope
from ars.domains.mcp.infrastructure import SigningKeyEventConsumer

EVENT_COUNT = 2


@pytest.fixture
def runner(clean_mcp: None) -> Any:
    loop_runner = LoopRunner()
    try:
        yield loop_runner
    finally:
        loop_runner.close()


@pytest.fixture
def capability_state() -> dict[str, Any]:
    return {}


def _scope() -> CallerScope:
    return CallerScope("tenant-1", "caller-a", "ws-1")


def _snapshot(key_id: str, revision: int = 1) -> Any:
    return make_snapshot(
        [make_mapping()],
        SnapshotSpec(signing_key_id=key_id, signing_key_revision=revision),
    )


@given("an ACTIVE, a RETIRING and a REVOKED signing key")
def three_key_states(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> None:
    stack = runner.stack(mcp_postgres, _scope())

    async def seed() -> dict[str, SigningKey]:
        active = await stack.seed_key("key-active")
        retiring = await stack.seed_key("key-retiring")
        revoked = await stack.seed_key("key-revoked")
        retired = await stack.key_service.retire(
            "key-retiring", reason="rotating", evidence_ref="test:retire"
        )
        revoked_now = await stack.key_service.revoke(
            "key-revoked",
            reason="compromised",
            evidence_ref="test:revoke",
            revocation_id="rev-1",
        )
        return {
            "active": active,
            "retiring": retired,
            "revoked": revoked_now,
            "retiring_signed": retiring,
            "revoked_signed": revoked,
        }

    capability_state["stack"] = stack
    capability_state["keys"] = runner.run(seed())


@when("a snapshot is signed or verified with each key")
def sign_and_verify(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    stack: CapabilityStack = capability_state["stack"]
    keys = capability_state["keys"]
    signer = JwsSnapshotSigner()
    active_snapshot = _snapshot("key-active")
    active_signature = signer.sign(
        envelope_payload(active_snapshot),
        key_id="key-active",
        key_revision=1,
        private_jwk=stack.private_keys.entries[("key-active", 1)],
    )
    retiring_snapshot = _snapshot("key-retiring")
    retiring_signature = signer.sign(
        envelope_payload(retiring_snapshot),
        key_id="key-retiring",
        key_revision=1,
        private_jwk=stack.private_keys.entries[("key-retiring", 1)],
    )
    revoked_snapshot = _snapshot("key-revoked")
    revoked_signature = signer.sign(
        envelope_payload(revoked_snapshot),
        key_id="key-revoked",
        key_revision=1,
        private_jwk=stack.private_keys.entries[("key-revoked", 1)],
    )
    capability_state["active"] = verify_envelope(
        active_signature, snapshot=active_snapshot, key=keys["active"], now=NOW
    )
    capability_state["retiring"] = verify_envelope(
        retiring_signature, snapshot=retiring_snapshot, key=keys["retiring"], now=NOW
    )
    try:
        verify_envelope(revoked_signature, snapshot=revoked_snapshot, key=keys["revoked"], now=NOW)
    except SigningKeyUnusable as error:
        capability_state["revoked_error"] = error


@then("only the ACTIVE key may sign a new snapshot")
def only_active_signs(capability_state: dict[str, Any]) -> None:
    keys = capability_state["keys"]
    assert can_sign(
        state=keys["active"].state,
        now=NOW,
        not_before=keys["active"].not_before,
        not_after=keys["active"].not_after,
        retire_at=None,
    )
    assert not can_sign(
        state=keys["retiring"].state,
        now=NOW,
        not_before=keys["retiring"].not_before,
        not_after=keys["retiring"].not_after,
        retire_at=keys["retiring"].retire_at,
    )
    assert not can_sign(
        state=keys["revoked"].state,
        now=NOW,
        not_before=keys["revoked"].not_before,
        not_after=keys["revoked"].not_after,
        retire_at=None,
    )


@then("the RETIRING key verifies only inside its validity window")
def retiring_window(capability_state: dict[str, Any]) -> None:
    assert capability_state["retiring"].envelope.signing_key_revision == 1


@then("the REVOKED key verifies nothing")
def revoked_verifies_nothing(capability_state: dict[str, Any]) -> None:
    assert isinstance(capability_state["revoked_error"], SigningKeyUnusable)


@given("a snapshot signed by an ACTIVE key")
def signed_by_active(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> None:
    stack = runner.stack(mcp_postgres, _scope())

    async def seed() -> None:
        await stack.seed_workspace([binding()])
        await stack.seed_key("key-1")

    runner.run(seed())
    stack.discovery = FakeDiscovery((discovered(),))
    runner.run(stack.refresh())
    capability_state["stack"] = stack
    stored = runner.run(stack.views.load_snapshot(_scope(), 1))
    assert stored is not None
    capability_state["before"] = (
        stored.snapshot.snapshot_digest,
        stored.snapshot.view_signature,
    )


@when("that key is revoked")
def revoke_key(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    capability_state["revoked"] = runner.run(
        capability_state["stack"].key_service.revoke(
            "key-1",
            reason="compromised",
            evidence_ref="test:revoke",
            revocation_id="rev-1",
        )
    )


@then("the head reports the view as unusable")
def head_unusable(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    view = runner.run(capability_state["stack"].view_service.open_capability_view(_scope()))
    assert view.handle.usable is False
    assert view.handle.key_state is KeyState.REVOKED


@then("the same key id cannot be revived or reused")
def cannot_revive(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    stack: CapabilityStack = capability_state["stack"]

    async def revive() -> None:
        private, public = key_pair()
        await stack.key_service.register(
            KeyRegistration(
                key_id="key-1",
                public_jwk=public,
                not_before=NOW,
                not_after=NOW,
                retire_at=None,
                evidence_ref="test:revive",
            )
        )
        assert private

    with pytest.raises(SigningKeyTransitionInvalid):
        runner.run(revive())


@then("the previously written snapshot bytes are unchanged")
def snapshot_bytes_unchanged(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    stored = runner.run(capability_state["stack"].views.load_snapshot(_scope(), 1))
    assert stored is not None
    assert (stored.snapshot.snapshot_digest, stored.snapshot.view_signature) == capability_state[
        "before"
    ]


@given("a revoked signing key and an unusable view")
def revoked_view(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> None:
    signed_by_active(runner, mcp_postgres, capability_state)
    revoke_key(runner, capability_state)
    head_unusable(runner, capability_state)


@when("only a new key is created, or only the head pointer is moved")
def only_new_key(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    capability_state["new_key"] = runner.run(capability_state["stack"].seed_key("key-2"))


@then("the view remains unusable")
def view_remains_unusable(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    view = runner.run(capability_state["stack"].view_service.open_capability_view(_scope()))
    assert view.handle.usable is False


@when("a new ACTIVE key re-signs the catalog into a new snapshot with a complete overlay and CAS")
def resign_with_new_key(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    capability_state["recovery"] = runner.run(capability_state["stack"].refresh())


@then("the new view becomes usable")
def new_view_usable(runner: LoopRunner, capability_state: dict[str, Any]) -> None:
    view = runner.run(capability_state["stack"].view_service.open_capability_view(_scope()))
    assert view.handle.usable is True
    assert view.handle.signing_key_id == "key-2"
    assert capability_state["recovery"].status == "published"


@given("a signing key state change")
def key_state_change(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> None:
    stack = runner.stack(mcp_postgres, _scope())

    async def change() -> SigningKey:
        await stack.seed_key("key-1")
        return await stack.key_service.retire(
            "key-1", reason="rotating", evidence_ref="test:retire"
        )

    capability_state["stack"] = stack
    capability_state["retired"] = runner.run(change())


@when("the change commits")
def change_commits(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> None:
    engine = runner.engine(mcp_postgres)

    async def count() -> int:
        async with engine.connect() as connection:
            value = await connection.execute(
                text("SELECT count(*) FROM mcp.signing_key_events WHERE key_id = 'key-1'")
            )
            return int(value.scalar_one())

    capability_state["event_count"] = runner.run(count())


@then("a signing key event is committed in the same transaction")
def event_same_transaction(capability_state: dict[str, Any]) -> None:
    assert capability_state["event_count"] == EVENT_COUNT


@then("replay returns contiguous revisions with duplicate and late events ignored")
def replay_contiguous(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> None:
    stack: CapabilityStack = capability_state["stack"]
    events = runner.run(stack.keys.replay("key-1", after_revision=0, limit=10))
    assert [event.key_revision for event in events] == [1, 2]
    consumer = SigningKeyEventConsumer(_factory(runner, mcp_postgres), "consumer-a")
    first = runner.run(consumer.deliver(events[0]))
    duplicate = runner.run(consumer.deliver(events[0]))
    assert first.status == "applied" and duplicate.status == "duplicate"
    runner.run(consumer.deliver(events[1]))
    late = runner.run(consumer.deliver(events[0]))
    assert late.status == "late"


@then("a gap pauses derivation and fails closed until replay closes it")
def gap_fails_closed(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> None:
    stack: CapabilityStack = capability_state["stack"]
    events = runner.run(stack.keys.replay("key-1", after_revision=0, limit=10))
    consumer = SigningKeyEventConsumer(_factory(runner, mcp_postgres), "consumer-b")
    runner.run(consumer.deliver(events[0]))
    runner.run(consumer.deliver(events[1]))
    gap_event = replace(events[1], key_revision=4, event_id="event-gap")
    with pytest.raises(KeyEventGap):
        runner.run(consumer.deliver(gap_event))
    capability_state["gap_cursor"] = runner.run(
        stack.keys.replay("key-1", after_revision=0, limit=10)
    )
    third = runner.run(
        stack.key_service.revoke(
            "key-1",
            reason="compromised",
            evidence_ref="test:revoke",
            revocation_id="rev-2",
        )
    )
    capability_state["third"] = third


@then("the consumer cursor persists across processes")
def cursor_persists(
    runner: LoopRunner, mcp_postgres: McpPostgres, capability_state: dict[str, Any]
) -> None:
    stack: CapabilityStack = capability_state["stack"]
    events = runner.run(stack.keys.replay("key-1", after_revision=0, limit=10))
    assert [event.key_revision for event in events] == [1, 2, 3]
    other_process = SigningKeyEventConsumer(_factory(runner, mcp_postgres), "consumer-b")
    applied = runner.run(other_process.deliver(events[2]))
    assert applied.status == "applied"
    duplicate = runner.run(other_process.deliver(events[2]))
    assert duplicate.status == "duplicate"


@given(
    "a head verification result, a discover cache entry and a keyset cursor bound to a key epoch"
)
def bound_derived_state(capability_state: dict[str, Any]) -> None:
    registry = TrustEpochRegistry()
    epoch = registry.observe("key-1", 1, KeyState.ACTIVE)
    cache = KeyBoundCache(registry=registry)
    cache.put(epoch, "head", {"usable": True})
    cache.put(epoch, "discover", {"tools": ["alpha"]})
    capability_state["registry"] = registry
    capability_state["cache"] = cache
    capability_state["epoch"] = epoch
    capability_state["cursor"] = {"key_id": "key-1", "key_revision": 1, "state": "ACTIVE"}


@when("a higher key revision or a REVOKED event is observed")
def observe_revocation(capability_state: dict[str, Any]) -> None:
    capability_state["new_epoch"] = capability_state["registry"].observe(
        "key-1", 2, KeyState.REVOKED
    )


@then("the process switches to a new trust epoch in one critical section")
def epoch_switched(capability_state: dict[str, Any]) -> None:
    assert capability_state["new_epoch"] != capability_state["epoch"]
    assert capability_state["new_epoch"].state is KeyState.REVOKED


@then("the old cache entries are rejected before they can be read")
def old_cache_rejected(capability_state: dict[str, Any]) -> None:
    assert capability_state["cache"].get(capability_state["epoch"], "head") is None
    assert capability_state["cache"].get(capability_state["epoch"], "discover") is None


@then("the old cursor returns capability view changed")
def old_cursor_rejected(capability_state: dict[str, Any]) -> None:
    validator = CursorValidator(registry=capability_state["registry"])
    with pytest.raises(CapabilityViewChanged):
        validator.validate(capability_state["cursor"])


@then("an unconfirmable key state fails closed")
def unconfirmable_fails_closed(capability_state: dict[str, Any]) -> None:
    validator = CursorValidator(registry=TrustEpochRegistry())
    with pytest.raises(SigningKeyUnusable):
        validator.validate(capability_state["cursor"])


def _factory(runner: LoopRunner, postgres: McpPostgres) -> Any:
    return async_sessionmaker(runner.engine(postgres, "mcp_app"), expire_on_commit=False)
