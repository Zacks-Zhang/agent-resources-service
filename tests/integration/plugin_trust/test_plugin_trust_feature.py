from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from contract.plugin_trust.test_trust_evaluation import _policy
from integration.plugin_trust.runtime import (
    FakeSigner,
    FakeVerifier,
    caller_transaction,
    plugin_trust_postgres,
)
from integration.plugin_trust.test_trust_registry import _artifact, _revocation, _seed
from pytest_bdd import scenario
from sqlalchemy import text

from ars.plugin_runtime.trust import (
    ArtifactSignature,
    DecisionCode,
    EvaluationContext,
    EventStatus,
    MutationMetadata,
    RevocationIndex,
    TrustConsumerRepository,
    TrustDecisionCache,
    TrustDecisionService,
    TrustEventStore,
    TrustLevel,
    TrustRegistry,
    TrustScope,
    TrustUnavailable,
    TrustViewGuard,
)

pytest_plugins = ["integration.plugin_trust.plugin_trust_steps"]
__all__ = ["plugin_trust_postgres"]

FEATURE = "../../../features/kernel/plugin_trust.feature"
AT = datetime(2026, 11, 30, tzinfo=UTC)
CONTEXT = EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT)


async def _seed_system(runtime) -> None:
    async with caller_transaction(runtime.admin_factory, "SYSTEM", "SYSTEM") as session:
        await _seed(TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT))


def _scoped_policy(scope_type: str, scope_id: str, sequence: int, runtime: str) -> dict[str, Any]:
    return {
        **_policy(scope_type, scope_id),
        "policy_id": f"feature-{scope_type.lower()}-{scope_id}",
        "trust_seq": sequence,
        "allowed_runtime": [runtime],
        "signature_algorithm_allowlist": ["EdDSA"],
        "allowed_anchor_ids": ["key-a"],
        "signer_anchor_id": "key-a",
    }


async def _register_policy(
    runtime, scope: TrustScope, *, tenant_id: str, runtime_name: str = "L2_APKG"
) -> None:
    async with caller_transaction(
        runtime.admin_factory,
        tenant_id,
        "*" if scope.scope_type.value == "TENANT" else scope.scope_id,
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        sequence = await registry.next_trust_seq(scope, tenant_id=tenant_id)
        await registry.register_policy(
            _scoped_policy(scope.scope_type.value, scope.scope_id, sequence, runtime_name),
            MutationMetadata(
                f"request-policy-{scope.scope_type.value}-{scope.scope_id}",
                "admin-1",
                AT,
                tenant_id,
            ),
        )


async def _publish(runtime) -> None:
    async with caller_transaction(runtime.admin_factory, "tenant-a", "caller-a") as session:
        await TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT).publish_view(
            CONTEXT
        )


async def _decision(runtime, *, digest: str | None = None):
    artifact = _artifact()
    if digest is not None:
        artifact["artifact_digest"] = digest
    async with caller_transaction(runtime.app_factory, "tenant-a", "caller-a") as session:
        return await TrustDecisionService(session, FakeVerifier()).evaluate(
            artifact=artifact,
            signatures=[ArtifactSignature("key-a", "EdDSA")],
            context=CONTEXT,
        )


async def _scoped_revocation(runtime, scope: TrustScope, *, tenant_id: str) -> None:
    async with caller_transaction(
        runtime.admin_factory,
        tenant_id,
        "*" if scope.scope_type.value == "TENANT" else scope.scope_id,
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        sequence = await registry.next_trust_seq(scope, tenant_id=tenant_id)
        revocation = _revocation(sequence)
        revocation.update(
            revocation_id=f"feature-{scope.scope_type.value}-{sequence}",
            scope_type=scope.scope_type.value,
            scope_id=scope.scope_id,
            trust_seq=sequence,
            request_id=f"feature-revocation-{scope.scope_type.value}-{sequence}",
        )
        await registry.revoke(revocation, tenant_id=tenant_id)


async def _real_intersection(runtime) -> None:
    await _seed_system(runtime)
    await _register_policy(runtime, TrustScope("TENANT", "tenant-a"), tenant_id="tenant-a")
    await _register_policy(runtime, TrustScope("CALLER", "caller-a"), tenant_id="tenant-a")
    await _publish(runtime)
    assert (await _decision(runtime)).code is DecisionCode.TRUSTED


async def _real_policy_denial(runtime) -> None:
    async with caller_transaction(runtime.admin_factory, "SYSTEM", "SYSTEM") as session:
        with pytest.raises(TrustUnavailable):
            await TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT).publish_view(
                CONTEXT
            )
    await _seed_system(runtime)
    await _register_policy(
        runtime,
        TrustScope("TENANT", "tenant-a"),
        tenant_id="tenant-a",
        runtime_name="L1_DECLARATIVE",
    )
    await _publish(runtime)
    assert (await _decision(runtime)).code is DecisionCode.RUNTIME_DENIED


async def _real_revocation_union(runtime) -> None:
    await _seed_system(runtime)
    for scope, tenant_id in (
        (TrustScope("SYSTEM", "SYSTEM"), "SYSTEM"),
        (TrustScope("TENANT", "tenant-a"), "tenant-a"),
        (TrustScope("CALLER", "caller-a"), "tenant-a"),
    ):
        await _scoped_revocation(runtime, scope, tenant_id=tenant_id)
    await _publish(runtime)
    assert (await _decision(runtime)).code is DecisionCode.ARTIFACT_REVOKED


async def _real_key_or_root_revocation(runtime, *, root: bool) -> None:
    await _seed_system(runtime)
    async with caller_transaction(runtime.admin_factory, "SYSTEM", "SYSTEM") as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        sequence = await registry.next_trust_seq(TrustScope("SYSTEM", "SYSTEM"))
        revocation = _revocation(sequence, "TRUST_ROOT" if root else "SIGNING_KEY")
        if root:
            revocation.update(
                subject_id="root",
                anchor_fingerprint="sha256:" + "0" * 64,
                reason="ROOT_COMPROMISE",
            )
        await registry.revoke(revocation, tenant_id="SYSTEM")
    await _publish(runtime)
    assert (await _decision(runtime)).code is DecisionCode.SIGNATURE_DENIED


async def _real_key_revocation(runtime) -> None:
    await _real_key_or_root_revocation(runtime, root=False)


async def _real_root_revocation(runtime) -> None:
    await _real_key_or_root_revocation(runtime, root=True)


async def _real_exact_artifact(runtime) -> None:
    await _seed_system(runtime)
    await _scoped_revocation(runtime, TrustScope("SYSTEM", "SYSTEM"), tenant_id="SYSTEM")
    await _publish(runtime)
    assert (await _decision(runtime, digest="sha256:" + "b" * 64)).code is DecisionCode.TRUSTED


async def _real_event_policy(runtime, *, gap: bool) -> None:
    await _seed_system(runtime)
    async with caller_transaction(runtime.admin_factory, "SYSTEM", "SYSTEM") as session:
        events = await TrustEventStore(session).replay(
            TrustScope("SYSTEM", "SYSTEM"), owner_tenant_id="SYSTEM", limit=3
        )
        consumer = TrustConsumerRepository(session, f"feature-gap-{gap}")
        if gap:
            assert (
                await consumer.deliver(events[1], owner_tenant_id="SYSTEM")
            ).status is EventStatus.GAP
        else:
            assert (
                await consumer.deliver(events[0], owner_tenant_id="SYSTEM")
            ).status is EventStatus.APPLIED
            assert (
                await consumer.deliver(events[0], owner_tenant_id="SYSTEM")
            ).status is EventStatus.DUPLICATE


async def _real_events(runtime) -> None:
    await _real_event_policy(runtime, gap=False)


async def _real_event_gap(runtime) -> None:
    await _real_event_policy(runtime, gap=True)


async def _real_view(runtime) -> None:
    await _seed_system(runtime)
    await _publish(runtime)
    assert (await _decision(runtime)).code is DecisionCode.TRUSTED
    async with caller_transaction(runtime.app_factory, "tenant-a", "caller-a") as session:
        row = (
            await session.execute(
                text(
                    "SELECT view.payload_source, index.payload_source "
                    "FROM plugin_trust.views view JOIN plugin_trust.revocation_indexes index "
                    "ON index.index_digest = view.revocation_index_digest "
                    "WHERE view.context_scope_type = 'CALLER' "
                    "AND view.context_scope_id = 'caller-a' AND view.owner_tenant_id = 'tenant-a'"
                )
            )
        ).one()
    view = json.loads(row[0])
    index_payload = json.loads(row[1])
    index = RevocationIndex.build(index_payload["revocations"], view["view_revision"])
    with pytest.raises(TrustUnavailable):
        TrustViewGuard(FakeVerifier()).accept(
            view, index, local_revision=0, now=AT + timedelta(seconds=61)
        )


async def _real_cache(runtime) -> None:
    await _seed_system(runtime)
    await _publish(runtime)
    async with caller_transaction(runtime.app_factory, "tenant-a", "caller-a") as app:
        service = TrustDecisionService(app, FakeVerifier(), decision_cache=TrustDecisionCache())
        assert (
            await service.evaluate(
                artifact=_artifact(),
                signatures=[ArtifactSignature("key-a", "EdDSA")],
                context=CONTEXT,
            )
        ).code is DecisionCode.TRUSTED
        await _scoped_revocation(runtime, TrustScope("SYSTEM", "SYSTEM"), tenant_id="SYSTEM")
        await _publish(runtime)
        assert (
            await service.evaluate(
                artifact=_artifact(),
                signatures=[ArtifactSignature("key-a", "EdDSA")],
                context=CONTEXT,
            )
        ).code is DecisionCode.ARTIFACT_REVOKED


REAL_CASES = {
    "test_policy_intersection": _real_intersection,
    "test_missing_or_incompatible_policy_fails_closed": _real_policy_denial,
    "test_revocations_are_unioned": _real_revocation_union,
    "test_key_revocation_is_threshold_aware": _real_key_revocation,
    "test_root_revocation_cascades": _real_root_revocation,
    "test_artifact_revocation_is_exact": _real_exact_artifact,
    "test_events_cannot_restore_trust": _real_events,
    "test_event_gap_replay": _real_event_gap,
    "test_stale_views_fail_closed": _real_view,
    "test_revocation_invalidates_cache": _real_cache,
}


async def _run_real_case(runtime, name: str) -> None:
    await REAL_CASES[name](runtime)


@pytest.fixture(autouse=True)
def postgres_backed_scenario(request, plugin_trust_postgres, clean_plugin_trust) -> None:
    del clean_plugin_trust
    if request.node.name in {
        "test_registry_mutation_is_atomic",
        "test_postgres_rls_isolation",
        "test_concurrent_registry_nodes",
    }:
        return
    asyncio.run(_run_real_case(plugin_trust_postgres, request.node.name))


@scenario(FEATURE, "SYSTEM, tenant, and caller policies are intersected")
def test_policy_intersection() -> None:
    pass


@scenario(FEATURE, "Missing or incompatible policy layers fail closed")
def test_missing_or_incompatible_policy_fails_closed() -> None:
    pass


@scenario(FEATURE, "Revocations are unioned across scopes")
def test_revocations_are_unioned() -> None:
    pass


@scenario(FEATURE, "Signing key revocation is threshold aware")
def test_key_revocation_is_threshold_aware() -> None:
    pass


@scenario(FEATURE, "Root revocation cascades through signing keys and policies")
def test_root_revocation_cascades() -> None:
    pass


@scenario(FEATURE, "Artifact revocation is exact and scope bound")
def test_artifact_revocation_is_exact() -> None:
    pass


@scenario(FEATURE, "Duplicate and out of order events cannot restore trust")
def test_events_cannot_restore_trust() -> None:
    pass


@scenario(FEATURE, "Event gaps stop one scope until paginated replay closes them")
def test_event_gap_replay() -> None:
    pass


@scenario(FEATURE, "Expired and stale signed views fail closed")
def test_stale_views_fail_closed() -> None:
    pass


@scenario(FEATURE, "A current revocation invalidates cached positive trust")
def test_revocation_invalidates_cache() -> None:
    pass


@scenario(FEATURE, "Registry mutation is one atomic fact, event, audit, index, and view commit")
def test_registry_mutation_is_atomic() -> None:
    pass


@scenario(FEATURE, "PostgreSQL RLS isolates caller and tenant trust facts")
def test_postgres_rls_isolation() -> None:
    pass


@scenario(FEATURE, "Concurrent nodes observe one registry revision and scope sequence")
def test_concurrent_registry_nodes() -> None:
    pass
