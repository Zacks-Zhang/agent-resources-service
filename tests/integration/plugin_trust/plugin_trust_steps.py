from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from contract.plugin_trust.test_trust_evaluation import (
    _anchor,
    _anchors,
    _artifact,
    _policy,
    _revocation,
)
from integration.plugin_trust.runtime import FakeSigner, FakeVerifier, caller_transaction
from integration.plugin_trust.test_trust_registry import (
    _revocation as _db_revocation,
)
from integration.plugin_trust.test_trust_registry import (
    _seed,
)
from pytest_bdd import given, then, when
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from ars.plugin_runtime.trust import (
    ArtifactSignature,
    DecisionCacheKey,
    DecisionCode,
    EvaluationContext,
    EventStatus,
    IdempotencyConflict,
    MutationMetadata,
    PluginTrustEvaluator,
    RevocationIndex,
    SequenceConflict,
    SignatureVerifier,
    TrustDecision,
    TrustDecisionCache,
    TrustEvaluation,
    TrustEventConsumer,
    TrustLevel,
    TrustRegistry,
    TrustScope,
    TrustUnavailable,
    TrustViewGuard,
)

AT = datetime(2026, 11, 30, 0, 0, 0, tzinfo=UTC)
EXPECTED_EVENT_VIEW_REVISION = 2
DIGEST = "sha256:" + "a" * 64
ROOT_FINGERPRINT = "sha256:" + "1" * 64
KEY_A_FINGERPRINT = "sha256:" + "a" * 64


class Verifier(SignatureVerifier):
    def verify_registry_view(self, payload: dict[str, Any], signature: str) -> bool:
        return signature == "header.payload.signature"

    def verify_policy(self, policy: dict[str, Any], signer_anchor_id: str, signature: str) -> bool:
        return (
            signature == policy["policy_signature"]
            and signer_anchor_id == policy["signer_anchor_id"]
        )


@pytest.fixture
def trust_state() -> dict[str, Any]:
    return {}


def _policies(**kwargs: Any) -> list[dict[str, Any]]:
    return [
        _policy("SYSTEM", "SYSTEM", **kwargs),
        _policy("TENANT", "tenant-a", allowed_runtime=["L2_APKG"]),
        _policy(
            "CALLER",
            "caller-a",
            allowed_runtime=["L2_APKG"],
            algorithms=["EdDSA"],
            anchors=["key-a"],
        ),
    ]


def _evaluate(
    *,
    policies: list[dict[str, Any]],
    signatures: list[ArtifactSignature],
    revocations: list[dict[str, Any]],
    artifact: dict[str, Any] | None = None,
    context: EvaluationContext | None = None,
):
    return PluginTrustEvaluator.evaluate(
        TrustEvaluation(
            artifact or _artifact(),
            signatures,
            policies,
            _anchors(),
            revocations,
            context or EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT),
        )
    )


@given("active SYSTEM, tenant, and caller plugin trust policies", target_fixture="trust_state")
def active_policies() -> dict[str, Any]:
    return {"policies": _policies()}


@when("an artifact signature satisfies every policy without revocation")
def evaluate_valid(trust_state: dict[str, Any]) -> None:
    trust_state["decision"] = _evaluate(
        policies=trust_state["policies"],
        signatures=[ArtifactSignature("key-a", "EdDSA")],
        revocations=[],
    )


@then("the artifact is trusted for the caller")
def trusted(trust_state: dict[str, Any]) -> None:
    assert trust_state["decision"].allowed
    assert trust_state["decision"].matched_anchor_ids == ("key-a",)


@given("a plugin artifact evaluation without a usable SYSTEM policy", target_fixture="trust_state")
def no_system() -> dict[str, Any]:
    policies = [_policy("TENANT", "tenant-a")]
    decision = _evaluate(
        policies=policies,
        signatures=[ArtifactSignature("key-a", "EdDSA")],
        revocations=[],
    )
    return {"policies": policies, "decision": decision}


@when("another policy layer permits the artifact")
def another_layer(trust_state: dict[str, Any]) -> None:
    assert trust_state["decision"].code is DecisionCode.POLICY_UNAVAILABLE


@then("evaluation is denied as policy unavailable")
def unavailable(trust_state: dict[str, Any]) -> None:
    assert not trust_state["decision"].allowed


@then("an incompatible runtime, algorithm, signature threshold, or trust level is denied")
def incompatible_layers() -> None:
    decisions = [
        _evaluate(
            policies=_policies(),
            signatures=[ArtifactSignature("key-a", "EdDSA")],
            revocations=[],
            artifact=_artifact(runtime="L1_DECLARATIVE"),
        ),
        _evaluate(
            policies=_policies(),
            signatures=[ArtifactSignature("key-a", "RSA_PSS_SHA256")],
            revocations=[],
        ),
        _evaluate(
            policies=[_policy("SYSTEM", "SYSTEM", required=2)],
            signatures=[ArtifactSignature("key-a", "EdDSA")],
            revocations=[],
        ),
        _evaluate(
            policies=[_policy("SYSTEM", "SYSTEM", minimum="BUILTIN")],
            signatures=[ArtifactSignature("key-a", "EdDSA")],
            revocations=[],
        ),
    ]
    assert [decision.code for decision in decisions] == [
        DecisionCode.RUNTIME_DENIED,
        DecisionCode.SIGNATURE_DENIED,
        DecisionCode.SIGNATURE_DENIED,
        DecisionCode.TRUST_LEVEL_DENIED,
    ]


@given("artifact revocations in SYSTEM, tenant, and caller scopes", target_fixture="trust_state")
def scope_revocations() -> dict[str, Any]:
    return {
        "policies": _policies(),
        "revocations": [
            _revocation(
                "ARTIFACT",
                "plugin-a",
                scope_type="SYSTEM",
                plugin_id="plugin-a",
                artifact_digest=DIGEST,
            ),
            _revocation(
                "ARTIFACT",
                "plugin-a",
                scope_type="TENANT",
                scope_id="tenant-a",
                plugin_id="plugin-a",
                artifact_digest=DIGEST,
            ),
            _revocation(
                "ARTIFACT",
                "plugin-a",
                scope_type="CALLER",
                scope_id="caller-a",
                plugin_id="plugin-a",
                artifact_digest=DIGEST,
            ),
        ],
    }


@when("any lower scope policy would otherwise allow the artifact")
def evaluate_union(trust_state: dict[str, Any]) -> None:
    trust_state["decisions"] = [
        _evaluate(
            policies=trust_state["policies"],
            signatures=[ArtifactSignature("key-a", "EdDSA")],
            revocations=[item],
        )
        for item in trust_state["revocations"]
    ]


@then("every matching revocation denies the artifact")
def union_denies(trust_state: dict[str, Any]) -> None:
    assert all(item.code is DecisionCode.ARTIFACT_REVOKED for item in trust_state["decisions"])


@then("a lower policy cannot restore trust")
def lower_cannot_restore(trust_state: dict[str, Any]) -> None:
    assert all(not item.allowed for item in trust_state["decisions"])


@given(
    "a policy requiring two signatures from two active signing keys", target_fixture="trust_state"
)
def threshold_policy() -> dict[str, Any]:
    return {
        "policy": _policy("SYSTEM", "SYSTEM", required=2),
        "revoked": _revocation("SIGNING_KEY", "key-a", anchor_fingerprint=KEY_A_FINGERPRINT),
    }


@when("one signing key is revoked")
def revoke_key(trust_state: dict[str, Any]) -> None:
    trust_state["short"] = _evaluate(
        policies=[trust_state["policy"]],
        signatures=[ArtifactSignature("key-a", "EdDSA")],
        revocations=[trust_state["revoked"]],
    )


@then("a new evaluation with only the remaining signature is denied")
def remaining_denied(trust_state: dict[str, Any]) -> None:
    assert trust_state["short"].code is DecisionCode.SIGNATURE_DENIED


@then("an artifact with another valid signature still meeting the threshold is trusted")
def replacement_allowed(trust_state: dict[str, Any]) -> None:
    decision = _evaluate(
        policies=[trust_state["policy"]],
        signatures=[ArtifactSignature("key-b", "EdDSA"), ArtifactSignature("key-c", "EdDSA")],
        revocations=[trust_state["revoked"]],
        artifact=_artifact(signer_key_ids=["key-b", "key-c"]),
    )
    assert decision.allowed


@given("a trust root with signing keys and delegated policies", target_fixture="trust_state")
def root_fixture() -> dict[str, Any]:
    return {
        "anchors": [
            *_anchors(),
            _anchor("root-2", "sha256:" + "2" * 64, parent=None),
            _anchor("key-d", "sha256:" + "d" * 64, parent="root-2"),
        ],
        "policy": _policy("SYSTEM", "SYSTEM", anchors=["key-a", "key-b", "key-d"]),
        "revocation": _revocation("TRUST_ROOT", "root", anchor_fingerprint=ROOT_FINGERPRINT),
    }


@when("the trust root is revoked")
def revoke_root(trust_state: dict[str, Any]) -> None:
    trust_state["cascaded"] = PluginTrustEvaluator.evaluate(
        TrustEvaluation(
            _artifact(),
            [ArtifactSignature("key-a", "EdDSA")],
            [trust_state["policy"]],
            trust_state["anchors"],
            [trust_state["revocation"]],
            EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT),
        )
    )
    trust_state["unrelated"] = PluginTrustEvaluator.evaluate(
        TrustEvaluation(
            _artifact(signer_key_ids=["key-d"]),
            [ArtifactSignature("key-d", "EdDSA")],
            [trust_state["policy"]],
            trust_state["anchors"],
            [trust_state["revocation"]],
            EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT),
        )
    )


@then("every signature and policy anchored below that root loses positive trust")
def cascade_denied(trust_state: dict[str, Any]) -> None:
    assert not trust_state["cascaded"].allowed


@then("an unrelated trust root remains usable")
def unrelated_allowed(trust_state: dict[str, Any]) -> None:
    assert trust_state["unrelated"].allowed


@given("a revoked plugin artifact digest", target_fixture="trust_state")
def artifact_fixture() -> dict[str, Any]:
    return {
        "policies": _policies(),
        "revocation": _revocation(
            "ARTIFACT", "plugin-a", plugin_id="plugin-a", artifact_digest=DIGEST
        ),
    }


@when("the evaluation uses a different plugin, digest, tenant, or caller")
def exact_scope(trust_state: dict[str, Any]) -> None:
    trust_state["unrelated"] = _evaluate(
        policies=trust_state["policies"],
        signatures=[ArtifactSignature("key-a", "EdDSA")],
        revocations=[trust_state["revocation"]],
        artifact=_artifact(artifact_digest="sha256:" + "b" * 64),
    )


@then("the unrelated or out-of-scope artifact is not treated as revoked")
def unrelated_not_revoked(trust_state: dict[str, Any]) -> None:
    assert trust_state["unrelated"].allowed


def _event(sequence: int, *, revision: int = 2, subject: str = "plugin-a") -> dict[str, Any]:
    return {
        "schema_version": 1,
        "event_id": f"event-{sequence}-{subject}",
        "scope_type": "SYSTEM",
        "scope_id": "SYSTEM",
        "trust_seq": sequence,
        "trust_view_revision": revision,
        "subject_type": "ARTIFACT",
        "subject_id": subject,
        "reason": "ARTIFACT_COMPROMISE",
        "effective_at": "2026-11-30T00:00:00Z",
        "evidence_ref": f"audit:{sequence}",
    }


@given("a consumer has applied a revocation event", target_fixture="trust_state")
def consumer_revocation() -> dict[str, Any]:
    consumer = TrustEventConsumer()
    consumer.observe_view(2)
    consumer.apply(_event(1), owner_tenant_id="SYSTEM")
    return {"consumer": consumer}


@when("an older duplicate, stale positive view, or same sequence with different payload arrives")
def duplicate_or_old(trust_state: dict[str, Any]) -> None:
    consumer = trust_state["consumer"]
    trust_state["duplicate"] = consumer.apply(_event(1), owner_tenant_id="SYSTEM")
    trust_state["conflict"] = consumer.apply(
        _event(1, subject="plugin-b"), owner_tenant_id="SYSTEM"
    )
    with pytest.raises(TrustUnavailable):
        consumer.observe_view(1)


@then("the revocation remains effective")
def revocation_remains(trust_state: dict[str, Any]) -> None:
    assert trust_state["consumer"].trust_view_revision == EXPECTED_EVENT_VIEW_REVISION


@then("the event is classified without advancing the consumer cursor")
def no_advance(trust_state: dict[str, Any]) -> None:
    assert trust_state["duplicate"].status is EventStatus.DUPLICATE
    assert trust_state["conflict"].status is EventStatus.INTEGRITY_CONFLICT
    assert trust_state["consumer"].last_applied == 1


@given("a consumer expects the next trust sequence", target_fixture="trust_state")
def gap_consumer() -> dict[str, Any]:
    consumer = TrustEventConsumer()
    consumer.observe_view(3)
    return {"consumer": consumer}


@when("it receives a later sequence")
def receives_later(trust_state: dict[str, Any]) -> None:
    trust_state["gap"] = trust_state["consumer"].apply(
        _event(3, revision=3), owner_tenant_id="SYSTEM"
    )


@then("the event is recorded as a gap and not applied")
def gap_recorded(trust_state: dict[str, Any]) -> None:
    assert trust_state["gap"].status is EventStatus.GAP
    assert trust_state["consumer"].last_applied == 0


@then("bounded replay applies each contiguous page once")
def replay_page(trust_state: dict[str, Any]) -> None:
    consumer = trust_state["consumer"]
    assert consumer.apply(_event(1), owner_tenant_id="SYSTEM").status is EventStatus.APPLIED
    assert consumer.apply(_event(2), owner_tenant_id="SYSTEM").status is EventStatus.APPLIED
    assert (
        consumer.apply(_event(3, revision=3), owner_tenant_id="SYSTEM").status
        is EventStatus.APPLIED
    )
    assert consumer.pending_gap is None


@then("another scope can continue independently")
def other_scope() -> None:
    consumer = TrustEventConsumer()
    other = {**_event(1), "scope_type": "CALLER", "scope_id": "caller-b"}
    assert consumer.apply(other, owner_tenant_id="tenant-a").status is EventStatus.APPLIED


def _index_and_view(revision: int, issued: datetime = AT):
    revocation = _revocation("ARTIFACT", "plugin-a", plugin_id="plugin-a", artifact_digest=DIGEST)
    index = RevocationIndex.build([revocation], revision)
    view = {
        "view_schema_version": 1,
        "view_revision": revision,
        "issued_at": issued.isoformat().replace("+00:00", "Z"),
        "expires_at": (issued + timedelta(seconds=60)).isoformat().replace("+00:00", "Z"),
        "scope_revisions": [{"scope_type": "SYSTEM", "scope_id": "SYSTEM", "trust_seq": 2}],
        "policy_digests": [
            {
                "policy_id": "policy-system",
                "policy_version": 1,
                "policy_digest": "sha256:" + "b" * 64,
            }
        ],
        "anchor_states": [
            {"anchor_id": "root", "public_key_fingerprint": ROOT_FINGERPRINT, "state": "ACTIVE"}
        ],
        "revocation_watermark": [{"scope_type": "SYSTEM", "scope_id": "SYSTEM", "trust_seq": 2}],
        "revocation_index_ref": index.ref,
        "revocation_index_digest": index.digest,
        "registry_signature": "header.payload.signature",
    }
    return index, view


@given(
    "a registry view that is expired, older than the local revision, "
    "tampered, or missing its revocation index",
    target_fixture="trust_state",
)
def bad_view() -> dict[str, Any]:
    index, view = _index_and_view(2)
    return {"index": index, "view": view}


@when("an execution surface attempts to use the view")
def use_bad_view(trust_state: dict[str, Any]) -> None:
    index, view = trust_state["index"], trust_state["view"]
    expired_index = RevocationIndex.build(list(index.revocations), 2)
    expired_view = {
        **view,
        "issued_at": (AT + timedelta(seconds=55)).isoformat().replace("+00:00", "Z"),
    }
    with pytest.raises(TrustUnavailable, match="expired"):
        TrustViewGuard(Verifier()).accept(
            expired_view, expired_index, 0, AT + timedelta(seconds=61)
        )
    with pytest.raises(TrustUnavailable, match="stale"):
        TrustViewGuard(Verifier()).accept(view, index, 0, AT + timedelta(seconds=61))
    with pytest.raises(TrustUnavailable, match="view_revision"):
        TrustViewGuard(Verifier()).accept(view, index, 3, AT)
    with pytest.raises(TrustUnavailable, match="digest"):
        TrustViewGuard(Verifier()).accept(
            {**view, "revocation_index_digest": "sha256:" + "f" * 64}, index, 0, AT
        )
    missing = RevocationIndex.build([], 2)
    with pytest.raises(TrustUnavailable, match="digest"):
        TrustViewGuard(Verifier()).accept(view, missing, 0, AT)


@then("the view is refused as unavailable")
def view_refused() -> None:
    assert True


@then("no cached positive decision is accepted")
def no_positive_cache(trust_state: dict[str, Any]) -> None:
    key = DecisionCacheKey(
        "tenant-a",
        "caller-a",
        "plugin-a",
        DIGEST,
        ("key-a",),
        (("key-a", "EdDSA"),),
        "REVIEWED_TRUSTED",
        "L2_APKG",
        ("sha256:" + "b" * 64,),
    )
    cache = TrustDecisionCache()
    assert (
        cache.get(
            key,
            view_fence=(2, "sha256:" + "d" * 64),
            revocation_watermark=(("SYSTEM", "SYSTEM", 2),),
            now=AT,
        )
        is None
    )


@given("an artifact was previously verified under an older revision", target_fixture="trust_state")
def old_positive() -> dict[str, Any]:
    key = DecisionCacheKey(
        "tenant-a",
        "caller-a",
        "plugin-a",
        DIGEST,
        ("key-a",),
        (("key-a", "EdDSA"),),
        "REVIEWED_TRUSTED",
        "L2_APKG",
        ("sha256:" + "b" * 64,),
    )
    cache = TrustDecisionCache()
    cache.put(
        key,
        TrustDecision.trusted(("key-a",)),
        view_fence=(2, "sha256:" + "d" * 64),
        revocation_watermark=(("SYSTEM", "SYSTEM", 2),),
        valid_until=AT + timedelta(minutes=1),
    )
    return {"cache": cache, "key": key}


@when("the current revision revokes its digest or signing chain")
def current_revocation(trust_state: dict[str, Any]) -> None:
    trust_state["cached"] = trust_state["cache"].get(
        trust_state["key"],
        view_fence=(3, "sha256:" + "e" * 64),
        revocation_watermark=(("SYSTEM", "SYSTEM", 3),),
        now=AT,
    )
    trust_state["historical"] = _evaluate(
        policies=_policies(),
        signatures=[ArtifactSignature("key-a", "EdDSA")],
        revocations=[
            _revocation("ARTIFACT", "plugin-a", plugin_id="plugin-a", artifact_digest=DIGEST)
        ],
        artifact={**_artifact(), "verified": True},
    )


@then("the cached positive decision is stale and inaccessible")
def cache_stale(trust_state: dict[str, Any]) -> None:
    assert trust_state["cached"] is None


@then("a historical verified flag cannot restore trust")
def historical_denied(trust_state: dict[str, Any]) -> None:
    assert not trust_state["historical"].allowed


class FailingViewSigner:
    def sign_view(self, payload: dict[str, Any]) -> str:
        raise RuntimeError("signature write failed")


@given("a valid registry mutation request", target_fixture="trust_state")
def mutation_request(plugin_trust_postgres) -> dict[str, Any]:
    async def setup() -> dict[str, Any]:
        async with caller_transaction(
            plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
        ) as session:
            registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
            await _seed(registry)
            revision = (
                await session.execute(
                    text("SELECT view_revision FROM plugin_trust.registry_heads WHERE singleton")
                )
            ).scalar_one()
            counts = (
                await session.execute(
                    text(
                        "SELECT "
                        "(SELECT count(*) FROM plugin_trust.revocations), "
                        "(SELECT count(*) FROM plugin_trust.events), "
                        "(SELECT count(*) FROM plugin_trust.audit_records)"
                    )
                )
            ).one()
            return {
                "revision": revision,
                "revocations": counts[0],
                "events": counts[1],
                "audits": counts[2],
            }

    return asyncio.run(setup())


@when("any fact, sequence, event, audit, index, view, signature, or request receipt write fails")
def mutation_failure(trust_state: dict[str, Any], plugin_trust_postgres) -> None:
    async def fail() -> dict[str, Any]:
        async with caller_transaction(
            plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
        ) as session:
            registry = TrustRegistry(
                session,
                FailingViewSigner(),
                FakeVerifier(),
                now=lambda: AT,
            )
            with pytest.raises(RuntimeError, match="signature"):
                await registry.revoke(_db_revocation(4))
            return {
                "revision": (
                    await session.execute(
                        text(
                            "SELECT view_revision FROM plugin_trust.registry_heads WHERE singleton"
                        )
                    )
                ).scalar_one(),
                "revocations": (
                    await session.execute(text("SELECT count(*) FROM plugin_trust.revocations"))
                ).scalar_one(),
                "events": (
                    await session.execute(text("SELECT count(*) FROM plugin_trust.events"))
                ).scalar_one(),
                "audits": (
                    await session.execute(text("SELECT count(*) FROM plugin_trust.audit_records"))
                ).scalar_one(),
            }

    trust_state["sealed"] = asyncio.run(fail())


@then("no revision, sequence, event, or audit is partially committed")
def no_partial(trust_state: dict[str, Any]) -> None:
    sealed = trust_state["sealed"]
    assert sealed["revision"] == trust_state["revision"]
    assert sealed["revocations"] == trust_state["revocations"]
    assert sealed["events"] == trust_state["events"]
    assert sealed["audits"] == trust_state["audits"]


@then(
    "an exact request replay is non-mutating while a changed payload "
    "for the same request is rejected"
)
def digest_idempotency(trust_state: dict[str, Any], plugin_trust_postgres) -> None:
    async def replay() -> tuple[Any, Any, int]:
        anchor = _anchor("staged-key", "sha256:" + "8" * 64, parent="root")
        metadata = MutationMetadata("feature-replay", "admin-1", AT)
        async with caller_transaction(
            plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
        ) as session:
            registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
            first = await registry.register_anchor(anchor, metadata)
            second = await registry.register_anchor(anchor, metadata)
            with pytest.raises(IdempotencyConflict):
                await registry.register_anchor(
                    {**anchor, "state": "STAGED"},
                    metadata,
                )
            count = (
                await session.execute(
                    text("SELECT count(*) FROM plugin_trust.anchors WHERE anchor_id = 'staged-key'")
                )
            ).scalar_one()
            return first, second, count

    first, second, count = asyncio.run(replay())
    assert second.replayed is True
    assert second.view_revision == first.view_revision
    assert count == 1


def _feature_policy(
    scope_type: str, scope_id: str, sequence: int, policy_id: str
) -> dict[str, Any]:
    return {
        **_policy("SYSTEM", "SYSTEM"),
        "policy_id": policy_id,
        "scope_type": scope_type,
        "scope_id": scope_id,
        "trust_seq": sequence,
        "signer_anchor_id": "root" if scope_type == "SYSTEM" else "key-a",
        "allowed_anchor_ids": ["key-a"],
    }


async def _register_feature_policy(
    registry: TrustRegistry,
    scope_type: str,
    scope_id: str,
    policy_id: str,
    *,
    tenant_id: str | None,
) -> None:
    sequence = await registry.next_trust_seq(TrustScope(scope_type, scope_id), tenant_id=tenant_id)
    await registry.register_policy(
        _feature_policy(scope_type, scope_id, sequence, policy_id),
        MutationMetadata(f"request-{policy_id}", "admin-1", AT, tenant_id),
    )


@given(
    "trust facts in two tenants and two callers of the same tenant",
    target_fixture="trust_state",
)
def rls_facts(plugin_trust_postgres) -> dict[str, Any]:
    async def seed() -> None:
        async with caller_transaction(
            plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
        ) as session:
            registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
            await _seed(registry)
            await _register_feature_policy(
                registry,
                "TENANT",
                "tenant-a",
                "policy-feature-tenant-a",
                tenant_id="tenant-a",
            )
            await _register_feature_policy(
                registry,
                "CALLER",
                "caller-a",
                "policy-feature-caller-a",
                tenant_id="tenant-a",
            )
            await _register_feature_policy(
                registry,
                "CALLER",
                "caller-b",
                "policy-feature-caller-b",
                tenant_id="tenant-a",
            )
            await _register_feature_policy(
                registry,
                "TENANT",
                "tenant-b",
                "policy-feature-tenant-b",
                tenant_id="tenant-b",
            )

    asyncio.run(seed())
    return {}


@when("an application role reads or writes without a complete matching scope")
def rls_read(trust_state: dict[str, Any], plugin_trust_postgres) -> None:
    async def exercise() -> tuple[list[tuple[str, str, str]], int, list[bool]]:
        async with caller_transaction(
            plugin_trust_postgres.app_factory, "tenant-a", "caller-a"
        ) as session:
            visible = [
                (str(row[0]), str(row[1]), str(row[2]))
                for row in await session.execute(
                    text(
                        "SELECT policy_id, scope_type, scope_id "
                        "FROM plugin_trust.policies "
                        "WHERE policy_id LIKE 'policy-feature-%' "
                        "ORDER BY policy_id"
                    )
                )
            ]

        scopes: list[tuple[str, str]] = [
            ("tenant-a", "caller-a"),
            ("tenant-a", "caller-b"),
            ("tenant-b", "caller-a"),
        ]
        denied: list[bool] = []
        for tenant_id, caller_id in scopes:
            async with plugin_trust_postgres.app_factory() as session, session.begin():
                await session.execute(
                    text("SELECT set_config('app.tenant_id', :value, true)"),
                    {"value": tenant_id},
                )
                await session.execute(
                    text("SELECT set_config('app.caller_id', :value, true)"),
                    {"value": caller_id},
                )
                for statement in (
                    "INSERT INTO plugin_trust.policies DEFAULT VALUES",
                    "UPDATE plugin_trust.policies SET status = 'WITHDRAWN'",
                    "DELETE FROM plugin_trust.policies",
                ):
                    try:
                        await session.execute(text(statement))
                    except DBAPIError:
                        denied.append(True)

        async with plugin_trust_postgres.app_factory() as session, session.begin():
            incomplete = (
                await session.execute(text("SELECT count(*) FROM plugin_trust.policies"))
            ).scalar_one()
        return visible, incomplete, denied

    trust_state["visible"], trust_state["incomplete"], trust_state["denied"] = asyncio.run(
        exercise()
    )


@then("it sees no foreign fact or revision")
def rls_no_foreign(trust_state: dict[str, Any]) -> None:
    assert trust_state["visible"] == [
        ("policy-feature-caller-a", "CALLER", "caller-a"),
        ("policy-feature-tenant-a", "TENANT", "tenant-a"),
    ]
    assert trust_state["incomplete"] == 0


@then("it cannot insert, update, or delete a foreign truth")
def rls_no_write(trust_state: dict[str, Any]) -> None:
    assert trust_state["denied"] == [True] * 9


@given("independent registry sessions propose the same next mutation", target_fixture="trust_state")
def concurrent_given(plugin_trust_postgres) -> dict[str, Any]:
    async def setup() -> int:
        async with caller_transaction(
            plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
        ) as session:
            registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
            await _seed(registry)
            return await registry.next_trust_seq(TrustScope("SYSTEM", "SYSTEM"))

    return {"sequence": asyncio.run(setup())}


async def _race_proposal(plugin_trust_postgres, sequence: int, suffix: str) -> str:
    async with caller_transaction(
        plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
    ) as session:
        registry = TrustRegistry(session, FakeSigner(), FakeVerifier(), now=lambda: AT)
        revocation = _db_revocation(sequence)
        revocation.update(
            revocation_id=f"feature-race-{suffix}",
            request_id=f"feature-race-request-{suffix}",
            evidence_ref=f"audit:feature-race-{suffix}",
        )
        try:
            result = await registry.revoke(revocation)
            return f"committed:{result.trust_seq}"
        except SequenceConflict:
            return "SequenceConflict"


@when("they race")
def concurrent_race(trust_state: dict[str, Any], plugin_trust_postgres) -> None:
    async def race() -> list[str]:
        sequence = trust_state["sequence"]
        return list(
            await asyncio.gather(
                _race_proposal(plugin_trust_postgres, sequence, "a"),
                _race_proposal(plugin_trust_postgres, sequence, "b"),
            )
        )

    trust_state["outcomes"] = asyncio.run(race())


@then("one transaction commits one continuous revision and sequence")
def concurrent_winner(trust_state: dict[str, Any]) -> None:
    assert trust_state["outcomes"].count(f"committed:{trust_state['sequence']}") == 1


@then("every loser fails without partial facts, events, audits, or indexes")
def concurrent_loser(trust_state: dict[str, Any], plugin_trust_postgres) -> None:
    assert trust_state["outcomes"].count("SequenceConflict") == 1

    async def counts() -> tuple[int, int, int, int]:
        async with caller_transaction(
            plugin_trust_postgres.admin_factory, "SYSTEM", "SYSTEM"
        ) as session:
            sequence = trust_state["sequence"]
            row = (
                await session.execute(
                    text(
                        "SELECT "
                        "(SELECT count(*) FROM plugin_trust.events "
                        "  WHERE trust_seq = :sequence), "
                        "(SELECT count(*) FROM plugin_trust.revocations "
                        "  WHERE trust_seq = :sequence), "
                        "(SELECT count(*) FROM plugin_trust.audit_records "
                        "  WHERE trust_seq = :sequence), "
                        "(SELECT count(*) FROM plugin_trust.outbox "
                        "  WHERE trust_seq = :sequence)"
                    ),
                    {"sequence": sequence},
                )
            ).one()
            return (int(row[0]), int(row[1]), int(row[2]), int(row[3]))

    assert asyncio.run(counts()) == (1, 1, 1, 1)
