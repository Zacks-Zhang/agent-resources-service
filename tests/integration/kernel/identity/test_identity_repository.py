from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import cast
from uuid import uuid4

import pytest
from integration.kernel.identity.runtime import (
    IdentityScope,
    identity_transaction,
    set_identity_scope,
)
from integration.kernel.identity.support import (
    ADMIN_SCOPE,
    AGENT_ID,
    AUDIENCE,
    CLIENT_ID,
    GRANT_REF,
    READ_SCOPE,
    SESSION_ID,
    SESSION_ISSUER,
    Seed,
    digest,
    operation_id,
    public_key,
    register_successor_key,
    rotate_session,
    seed_identity,
)
from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

import ars.kernel.identity._revocations as revocation_module
import ars.kernel.identity._snapshot as snapshot_module
import ars.kernel.identity.fence as fence_module
import ars.kernel.identity.repository as repository_module
from ars.contracts.canonicalization import canonical_bytes
from ars.kernel.identity._validation import scope_set_digest
from ars.kernel.identity.facts import SessionMode
from ars.kernel.identity.fence import (
    DOMAIN,
    FenceDecision,
    FenceRejected,
    FenceRequirement,
    FenceSnapshot,
    FenceUnavailable,
    IdentityFenceRepository,
    seal_snapshot_payload,
    snapshot_from_payload,
)
from ars.kernel.identity.jws import public_key_fingerprint
from ars.kernel.identity.models import ActorContext, ActorSource
from ars.kernel.identity.primitives import (
    Agent,
    AuthenticatedCaller,
    DelegationEntry,
    EndUser,
    SessionIdentity,
)
from ars.kernel.identity.repository import (
    IdentityConflict,
    IdentityFactKind,
    IdentityFactRejected,
    IdentityRepository,
)

FRESH_SNAPSHOT_READS = 3
DIGEST_TEXT_LENGTH = 71
SECOND_REVISION = 2
FENCE_EPOCH_TWO = 2
FENCE_EPOCH_THREE = 3


def _caller(seed: Seed) -> AuthenticatedCaller:
    return AuthenticatedCaller(
        seed.scope.tenant_id,
        seed.scope.caller_id,
        seed.client_id,
        (ADMIN_SCOPE, READ_SCOPE),
        digest("credential-generation"),
        datetime.now(UTC) + timedelta(hours=2),
    )


def _actor(seed: Seed, *, key_id: str = "key-one", fingerprint: str | None = None) -> ActorContext:
    now = datetime.now(UTC)
    delegation = DelegationEntry(
        seed.grant_ref,
        seed.issuer,
        "subject-one",
        AUDIENCE,
        scope_set_digest([READ_SCOPE]),
        seed.delegation_expires_at,
    )
    return ActorContext(
        source=ActorSource.CALLER_ASSERTION,
        actor_issuer=seed.issuer,
        actor_subject="subject-one",
        authenticated_client_id=seed.client_id,
        end_user=EndUser("https://users.example.test", "user-one"),
        agent=Agent("https://agents.example.test", AGENT_ID),
        session=SessionIdentity(seed.session_issuer, seed.session_id, "epoch-one"),
        delegation_chain=(delegation,),
        assertion_audience=AUDIENCE,
        assertion_key_id=key_id,
        assertion_key_fingerprint=fingerprint or seed.key_fingerprint,
        assertion_scope_digest=scope_set_digest([READ_SCOPE]),
        actor_context_not_after=min(
            now + timedelta(minutes=45), seed.not_after, seed.delegation_expires_at
        ),
    )


def _requirement(seed: Seed, *, context: ActorContext | None = None) -> FenceRequirement:
    return FenceRequirement(
        caller=_caller(seed),
        actor_context=context or _actor(seed),
        effective_scopes=(READ_SCOPE,),
        policy_revision="policy-1",
        policy_observed_at=datetime.now(UTC),
    )


async def _payload(
    factory: async_sessionmaker[AsyncSession], scope: IdentityScope
) -> dict[str, object]:
    async with identity_transaction(factory, scope) as session:
        value = await session.scalar(
            text(
                "SELECT identity.get_current_snapshot("
                ":tenant_id, :caller_id, :client_id, "
                "CAST(:delegation_grant_refs AS text[]))"
            ),
            {
                "tenant_id": scope.tenant_id,
                "caller_id": scope.caller_id,
                "client_id": CLIENT_ID,
                "delegation_grant_refs": [GRANT_REF],
            },
        )
    assert isinstance(value, dict)
    return value


def _reverse(value: object) -> object:
    if isinstance(value, dict):
        return {key: _reverse(item) for key, item in reversed(list(value.items()))}
    if isinstance(value, list):
        return [_reverse(item) for item in reversed(value)]
    return value


def _snapshot(
    payload: Mapping[str, object],
    requirement: FenceRequirement,
    *,
    now: datetime | None = None,
) -> FenceSnapshot:
    return snapshot_from_payload(seal_snapshot_payload(payload), requirement, now=now)


def _caller_only_payload() -> tuple[dict[str, object], FenceRequirement]:
    now = datetime.now(UTC)
    caller = AuthenticatedCaller(
        "tenant-pure",
        "caller-pure",
        "client-pure",
        (READ_SCOPE,),
        digest("pure-credential"),
        now + timedelta(hours=1),
    )
    context = ActorContext(
        ActorSource.CALLER_ONLY,
        None,
        None,
        caller.client_id,
        None,
        None,
        None,
        (),
        None,
        None,
        None,
        None,
        now + timedelta(minutes=30),
    )
    requirement = FenceRequirement(
        caller,
        context,
        (READ_SCOPE,),
        "policy-pure",
        now,
    )
    timestamp = "2026-11-25T00:00:00Z"
    payload: dict[str, object] = {
        "schema_version": 1,
        "contract_schema_version": 1,
        "tenant_id": caller.tenant_id,
        "caller_id": caller.caller_id,
        "requested_client_id": caller.client_id,
        "client": {
            "tenant_id": caller.tenant_id,
            "caller_id": caller.caller_id,
            "client_id": caller.client_id,
            "scopes": [READ_SCOPE],
            "scope_digest": scope_set_digest([READ_SCOPE]),
            "state": "ACTIVE",
            "revision": 1,
            "revocation_revision": 0,
            "created_at": timestamp,
            "updated_at": timestamp,
            "revoked_at": None,
        },
        "clients": [
            {
                "tenant_id": caller.tenant_id,
                "caller_id": caller.caller_id,
                "client_id": caller.client_id,
                "scopes": [READ_SCOPE],
                "scope_digest": scope_set_digest([READ_SCOPE]),
                "state": "ACTIVE",
                "revision": 1,
                "revocation_revision": 0,
                "created_at": timestamp,
                "updated_at": timestamp,
                "revoked_at": None,
            }
        ],
        "issuer_scopes": [],
        "signing_keys": [
            {
                "tenant_id": caller.tenant_id,
                "caller_id": caller.caller_id,
                "issuer": "issuer-a",
                "key_id": "key-a",
                "caller_metadata": "kept",
            },
            {
                "tenant_id": caller.tenant_id,
                "caller_id": caller.caller_id,
                "issuer": "issuer-z",
                "key_id": "key-z",
                "caller_metadata": "second",
            },
        ],
        "sessions": [],
        "delegations": [],
        "revoked_delegations": [],
        "revocations": [],
        "fence": {
            "fence_epoch": 1,
            "last_revocation_id": None,
            "updated_at": timestamp,
        },
    }
    return payload, requirement


def test_caller_only_snapshot_digest_is_exposed_without_dropping_fact_fields() -> None:
    payload, requirement = _caller_only_payload()
    with pytest.raises(FenceUnavailable):
        snapshot_from_payload(payload, requirement)
    sealed = seal_snapshot_payload(payload)
    snapshot = snapshot_from_payload(sealed, requirement)
    keys = cast(list[dict[str, object]], snapshot.payload["signing_keys"])
    assert keys[0]["caller_metadata"] == "kept"
    expected = (
        "sha256:" + hashlib.sha256(DOMAIN + canonical_bytes(dict(snapshot.payload))).hexdigest()
    )
    assert snapshot.snapshot_digest == expected
    supplied = deepcopy(sealed)
    assert snapshot_from_payload(supplied, requirement).snapshot_digest == expected
    reordered = _reverse(sealed)
    assert isinstance(reordered, dict)
    assert snapshot_from_payload(reordered, requirement).snapshot_digest == expected
    supplied["snapshot_digest"] = "sha256:" + "0" * 64
    with pytest.raises(FenceUnavailable):
        snapshot_from_payload(supplied, requirement)


def test_repository_defensive_shape_and_value_failures_are_fixed() -> None:
    unavailable = repository_module.IdentityRepositoryUnavailable()
    assert str(unavailable) == "identity repository unavailable"
    callbacks: tuple[Callable[[], object], ...] = (
        lambda: repository_module._mapping([], "mapping"),
        lambda: repository_module._mapping({1: "bad-key"}, "mapping"),
        lambda: repository_module._sequence("not-a-list", "sequence"),
        lambda: repository_module._string(1),
        lambda: repository_module._integer(True),
        lambda: repository_module._timestamp(1),
        lambda: repository_module._timestamp("not-a-time"),
        lambda: repository_module._state("NOT_A_STATE"),
        lambda: repository_module._required({}, "missing"),
    )
    for callback in callbacks:
        with pytest.raises(repository_module.IdentityRepositoryUnavailable):
            callback()

    integrity = repository_module.IdentityIntegrityError()
    assert str(integrity) == "identity integrity violation"
    payload, requirement = _caller_only_payload()
    wrong_scope = deepcopy(payload)
    wrong_scope["tenant_id"] = "other-tenant"
    with pytest.raises(repository_module.IdentityRepositoryUnavailable):
        repository_module._scoped_snapshot(wrong_scope, requirement.caller)
    key = cast(list[dict[str, object]], payload["signing_keys"])[0]
    bad_key = dict(key, session_mode="NOT_A_MODE")
    with pytest.raises(repository_module.IdentityRepositoryUnavailable):
        repository_module.signing_key_fact(bad_key)
    with pytest.raises(repository_module.IdentityRepositoryUnavailable):
        repository_module._fact(lambda _: (_ for _ in ()).throw(ValueError("bad")), {})


@pytest.mark.asyncio
async def test_repository_commands_use_real_parameterized_sql(
    session_factory: async_sessionmaker[AsyncSession], identity_scope: IdentityScope
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    now = datetime.now(UTC)
    second_issuer = "https://issuer-two.example.test"
    async with identity_transaction(session_factory, identity_scope) as session:
        repository = IdentityRepository(session)
        assert (
            await repository.register_client(
                tenant_id=seed.scope.tenant_id,
                caller_id=seed.scope.caller_id,
                client_id="client-two",
                scopes=[READ_SCOPE],
                scope_digest=scope_set_digest([READ_SCOPE]),
                operation_id=operation_id(),
                evidence_digest=digest("client-two"),
            )
            == 1
        )
        assert (
            await repository.register_issuer_scope(
                tenant_id=seed.scope.tenant_id,
                caller_id=seed.scope.caller_id,
                issuer=second_issuer,
                scopes=[READ_SCOPE],
                scope_digest=scope_set_digest([READ_SCOPE]),
                not_before=seed.not_before,
                not_after=now + timedelta(hours=2),
                operation_id=operation_id(),
                evidence_digest=digest("issuer-two"),
            )
            == 1
        )
        assert (
            await repository.rotate_issuer_scope(
                tenant_id=seed.scope.tenant_id,
                caller_id=seed.scope.caller_id,
                issuer=second_issuer,
                scopes=[READ_SCOPE],
                scope_digest=scope_set_digest([READ_SCOPE]),
                not_before=now - timedelta(minutes=2),
                not_after=now + timedelta(hours=3),
                operation_id=operation_id(),
                evidence_digest=digest("issuer-two-refresh"),
            )
            == SECOND_REVISION
        )
        assert (
            await repository.register_session(
                tenant_id=seed.scope.tenant_id,
                caller_id=seed.scope.caller_id,
                session_issuer=seed.session_issuer,
                session_id="session-two",
                session_epoch="epoch-one",
                client_id=seed.client_id,
                signing_key_issuer=seed.issuer,
                signing_key_id="key-one",
                not_before=seed.not_before,
                not_after=seed.not_after,
                operation_id=operation_id(),
                evidence_digest=digest("session-two"),
            )
            == 1
        )
        assert (
            await repository.rotate_session(
                tenant_id=seed.scope.tenant_id,
                caller_id=seed.scope.caller_id,
                session_issuer=seed.session_issuer,
                session_id="session-two",
                session_epoch="epoch-two",
                client_id=seed.client_id,
                signing_key_issuer=seed.issuer,
                signing_key_id="key-one",
                not_before=seed.not_before,
                not_after=seed.not_after,
                operation_id=operation_id(),
                evidence_digest=digest("session-two-rotate"),
            )
            == SECOND_REVISION
        )
        assert (
            await repository.register_delegation(
                tenant_id=seed.scope.tenant_id,
                caller_id=seed.scope.caller_id,
                grant_ref="grant-two",
                issuer=seed.issuer,
                subject="subject-one",
                audience=AUDIENCE,
                client_id=seed.client_id,
                scopes=[READ_SCOPE],
                scope_digest=scope_set_digest([READ_SCOPE]),
                delegation_key_issuer=seed.issuer,
                delegation_key_id="key-one",
                delegation_key_fingerprint=seed.key_fingerprint,
                expires_at=seed.delegation_expires_at,
                operation_id=operation_id(),
                evidence_digest=digest("grant-two"),
            )
            == 1
        )
        assert (
            await repository.rotate_delegation_key(
                tenant_id=seed.scope.tenant_id,
                caller_id=seed.scope.caller_id,
                grant_ref="grant-two",
                delegation_key_issuer=seed.issuer,
                delegation_key_id="key-one",
                delegation_key_fingerprint=seed.key_fingerprint,
                operation_id=operation_id(),
                evidence_digest=digest("grant-two-rotation"),
            )
            == SECOND_REVISION
        )
        with pytest.raises(ValueError):
            await repository.register_issuer_scope(unexpected="value")


@pytest.mark.asyncio
async def test_fence_single_statement_and_repeatable_read_fresh_connection(
    application_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    identity_scope: IdentityScope,
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    material = public_key("unrelated-revoked-key")
    await register_successor_key(
        session_factory,
        seed,
        key_id="unrelated-key",
        public_material=material,
        fingerprint=public_key_fingerprint(material),
    )
    statements: list[str] = []

    def capture(_conn: object, _cursor: object, statement: str, *_args: object) -> None:
        if "identity.get_current_snapshot" in statement:
            statements.append(statement)

    event.listen(application_engine.sync_engine, "before_cursor_execute", capture)
    reader = session_factory()
    try:
        await reader.connection(execution_options={"isolation_level": "REPEATABLE READ"})
        await set_identity_scope(reader, identity_scope)
        statements.clear()
        repository = IdentityFenceRepository(reader, session_factory)
        first = await repository.get_current(_requirement(seed))
        with pytest.raises(FenceUnavailable):
            await IdentityFenceRepository(reader).fresh_second_read(_requirement(seed), first)
        async with identity_transaction(session_factory, identity_scope) as writer:
            await IdentityRepository(writer).revoke_fact(
                tenant_id=seed.scope.tenant_id,
                caller_id=seed.scope.caller_id,
                subject_kind=IdentityFactKind.SIGNING_KEY,
                subject_issuer=seed.issuer,
                subject_id="unrelated-key",
                reason_code="KEY_COMPROMISE",
                operation_id=operation_id(),
                evidence_digest=digest("revoke-unrelated-key"),
            )
        stale = await IdentityFenceRepository(reader).get_current(_requirement(seed))
        fresh = await repository.fresh_second_read(_requirement(seed), first)
    finally:
        await reader.rollback()
        await reader.close()
        event.remove(application_engine.sync_engine, "before_cursor_execute", capture)
    assert first.snapshot.fence_epoch == stale.snapshot.fence_epoch == 1
    assert fresh.snapshot.fence_epoch == FENCE_EPOCH_TWO
    assert fresh.snapshot.snapshot_digest != first.snapshot.snapshot_digest
    assert len(statements) == FRESH_SNAPSHOT_READS
    assert all(
        "task" not in statement.lower().replace("task_authorization", "")
        for statement in statements
    )


@pytest.mark.asyncio
async def test_snapshot_exposes_digest_and_retains_all_fact_fields(
    session_factory: async_sessionmaker[AsyncSession], identity_scope: IdentityScope
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    raw = await _payload(session_factory, identity_scope)
    requirement = _requirement(seed)
    base = _snapshot(raw, requirement)
    assert base.snapshot_digest.startswith("sha256:")
    assert len(base.snapshot_digest) == DIGEST_TEXT_LENGTH
    canonical = "sha256:" + hashlib.sha256(DOMAIN + canonical_bytes(dict(base.payload))).hexdigest()
    assert base.snapshot_digest == canonical

    enriched = deepcopy(raw)
    signing_keys = cast(list[dict[str, object]], enriched["signing_keys"])
    signing_keys[0]["caller_metadata"] = "must-remain"
    with_extra = _snapshot(enriched, requirement)
    payload_keys = cast(list[dict[str, object]], with_extra.payload["signing_keys"])
    assert payload_keys[0]["caller_metadata"] == "must-remain"
    assert with_extra.snapshot_digest != base.snapshot_digest

    supplied = seal_snapshot_payload(raw)
    assert snapshot_from_payload(supplied, requirement).snapshot_digest == base.snapshot_digest
    bad = deepcopy(supplied)
    bad["snapshot_digest"] = "sha256:" + "0" * 64
    with pytest.raises(FenceUnavailable):
        snapshot_from_payload(bad, requirement)

    reordered = _reverse(raw)
    assert isinstance(reordered, dict)
    assert _snapshot(reordered, requirement).snapshot_digest == base.snapshot_digest


@pytest.mark.asyncio
async def test_snapshot_rejects_wrong_bindings_version_source_and_missing_facts(
    session_factory: async_sessionmaker[AsyncSession], identity_scope: IdentityScope
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    raw = await _payload(session_factory, identity_scope)
    requirement = _requirement(seed)
    mutations = (
        ("tenant_id", "other-tenant"),
        ("caller_id", "other-caller"),
        ("requested_client_id", "other-client"),
        ("contract_schema_version", 2),
    )
    for name, value in mutations:
        changed = deepcopy(raw)
        changed[name] = value
        with pytest.raises(FenceUnavailable):
            _snapshot(changed, requirement)
    client = deepcopy(raw)
    client_fact = cast(dict[str, object], client["client"])
    client_fact["client_id"] = "other-client"
    with pytest.raises(FenceUnavailable):
        _snapshot(client, requirement)
    missing = deepcopy(raw)
    missing["signing_keys"] = []
    with pytest.raises(FenceUnavailable):
        _snapshot(missing, requirement)
    fake_caller_only = replace(_actor(seed), source=ActorSource.CALLER_ONLY)
    with pytest.raises(FenceUnavailable):
        _snapshot(raw, _requirement(seed, context=fake_caller_only))


@pytest.mark.asyncio
async def test_current_rotation_revocation_and_independent_instances(
    session_factory: async_sessionmaker[AsyncSession], identity_scope: IdentityScope
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    first = await _payload(session_factory, identity_scope)
    second = await _payload(session_factory, identity_scope)
    first_decision = _snapshot(first, _requirement(seed))
    second_decision = _snapshot(second, _requirement(seed))
    assert first_decision.snapshot_digest == second_decision.snapshot_digest

    successor_material = public_key("key-two")
    successor_fingerprint = public_key_fingerprint(successor_material)
    now = datetime.now(UTC)
    async with identity_transaction(session_factory, identity_scope) as session:
        repository = IdentityRepository(session)
        assert (
            await repository.register_signing_key(
                tenant_id=seed.scope.tenant_id,
                caller_id=seed.scope.caller_id,
                issuer=seed.issuer,
                key_id="key-two",
                public_key=public_key("key-two"),
                key_fingerprint=successor_fingerprint,
                allowed_client_ids=[CLIENT_ID],
                allowed_audiences=[AUDIENCE],
                allowed_workspaces=["workspace-one"],
                allowed_end_user_issuers=["https://users.example.test"],
                allowed_agent_ids=[AGENT_ID],
                allowed_agent_scopes=[READ_SCOPE],
                allowed_session_issuers=[SESSION_ISSUER],
                session_mode=SessionMode.CALLER_ASSERTED,
                not_before=now - timedelta(minutes=1),
                not_after=now + timedelta(minutes=90),
                operation_id=operation_id(),
                evidence_digest=digest("register-key-two"),
            )
            == 1
        )
        assert (
            await repository.retire_signing_key(
                tenant_id=seed.scope.tenant_id,
                caller_id=seed.scope.caller_id,
                issuer=seed.issuer,
                key_id="key-one",
                operation_id=operation_id(),
                evidence_digest=digest("retire-key-one"),
            )
            == SECOND_REVISION
        )
        rotated = await IdentityFenceRepository(session).get_current(
            _requirement(
                seed,
                context=_actor(seed, key_id="key-two", fingerprint=successor_fingerprint),
            )
        )
    assert rotated.snapshot.fence_epoch == 1

    async with identity_transaction(session_factory, identity_scope) as session:
        await IdentityRepository(session).revoke_fact(
            tenant_id=seed.scope.tenant_id,
            caller_id=seed.scope.caller_id,
            subject_kind=IdentityFactKind.SIGNING_KEY,
            subject_issuer=seed.issuer,
            subject_id="key-two",
            reason_code="KEY_COMPROMISE",
            operation_id=operation_id(),
            evidence_digest=digest("revoke-key-two"),
        )
    with pytest.raises(FenceRejected):
        async with identity_transaction(session_factory, identity_scope) as session:
            await IdentityFenceRepository(session).get_current(
                _requirement(
                    seed,
                    context=_actor(seed, key_id="key-two", fingerprint=successor_fingerprint),
                )
            )


@pytest.mark.asyncio
async def test_stale_policy_fails_closed(
    session_factory: async_sessionmaker[AsyncSession], identity_scope: IdentityScope
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    requirement = _requirement(seed)
    stale = replace(
        requirement,
        policy_observed_at=datetime.now(UTC) - timedelta(seconds=61),
    )
    payload = await _payload(session_factory, identity_scope)
    with pytest.raises(FenceUnavailable):
        _snapshot(payload, stale)


@pytest.mark.asyncio
async def test_fence_primitive_and_binding_defenses(
    session_factory: async_sessionmaker[AsyncSession], identity_scope: IdentityScope
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    raw = await _payload(session_factory, identity_scope)
    requirement = _requirement(seed)
    now = datetime.now(UTC)
    callbacks = (
        lambda: snapshot_module._object([], None),
        lambda: snapshot_module._object({}, frozenset({"required"})),
        lambda: snapshot_module._text(""),
        lambda: snapshot_module._strings([1]),
        lambda: snapshot_module._time(1),
        lambda: snapshot_module._time("not-a-time"),
        lambda: snapshot_module._sort_scopes({"scopes": [1]}),
    )
    for callback in callbacks:
        with pytest.raises(FenceUnavailable):
            callback()
    for invalid in ({**raw, "snapshot_digest": 1}, {**raw, "extra": True}, {**raw, "clients": ""}):
        with pytest.raises(FenceUnavailable):
            snapshot_module._normalize(invalid)
    with pytest.raises(FenceUnavailable):
        snapshot_module._require_usable({"state": "INVALID"}, now, now + timedelta(minutes=1))
    with pytest.raises(FenceUnavailable):
        snapshot_module._require_usable({"state": "ACTIVE"}, now, now + timedelta(minutes=1))
    with pytest.raises(FenceRejected):
        snapshot_module._require_usable(
            {"state": "ACTIVE", "not_before": (now + timedelta(minutes=1)).isoformat()},
            now,
            now + timedelta(minutes=2),
        )
    with pytest.raises(FenceRejected):
        snapshot_module._require_usable(
            {"state": "ACTIVE", "not_before": (now - timedelta(minutes=1)).isoformat()},
            now,
            now - timedelta(seconds=1),
        )
    caller_expired = replace(requirement, caller=replace(requirement.caller, not_after=now))
    with pytest.raises(FenceRejected):
        _snapshot(raw, caller_expired, now=now)
    client_mismatch = replace(requirement.actor_context, authenticated_client_id="other-client")
    with pytest.raises(FenceRejected):
        _snapshot(raw, replace(requirement, actor_context=client_mismatch), now=now)
    stale = replace(requirement, policy_observed_at=now - timedelta(seconds=61))
    with pytest.raises(FenceUnavailable):
        _snapshot(raw, stale, now=now)


@pytest.mark.asyncio
async def test_fence_client_context_and_key_defenses(
    session_factory: async_sessionmaker[AsyncSession], identity_scope: IdentityScope
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    raw = await _payload(session_factory, identity_scope)
    requirement = _requirement(seed)
    now = datetime.now(UTC)
    client = cast(dict[str, object], deepcopy(raw["client"]))
    for name, value, expected in (
        ("extra", True, FenceUnavailable),
        ("state", "REVOKED", FenceRejected),
        ("scope_digest", "sha256:" + "0" * 64, FenceRejected),
    ):
        changed = deepcopy(client)
        if name == "extra":
            changed[name] = value
        else:
            changed[name] = value
        changed_payload = deepcopy(raw)
        changed_payload["client"] = changed
        if name != "extra":
            cast(list[dict[str, object]], changed_payload["clients"])[0] = deepcopy(changed)
        with pytest.raises(expected):
            _snapshot(changed_payload, requirement, now=now)
    narrow = deepcopy(client)
    narrow["scopes"] = ["resources:other"]
    narrow["scope_digest"] = scope_set_digest(["resources:other"])
    narrow_payload = deepcopy(raw)
    narrow_payload["client"] = narrow
    cast(list[dict[str, object]], narrow_payload["clients"])[0] = deepcopy(narrow)
    with pytest.raises(FenceRejected):
        _snapshot(narrow_payload, requirement, now=now)

    context = requirement.actor_context
    for changed in (
        replace(context, assertion_key_id=None),
        replace(context, end_user=None),
    ):
        with pytest.raises(FenceUnavailable):
            _snapshot(raw, replace(requirement, actor_context=changed), now=now)
    expired = replace(context, actor_context_not_after=now)
    with pytest.raises(FenceRejected):
        _snapshot(raw, replace(requirement, actor_context=expired), now=now)
    wrong_scope_digest = replace(context, assertion_scope_digest=scope_set_digest([ADMIN_SCOPE]))
    with pytest.raises(FenceRejected):
        _snapshot(raw, replace(requirement, actor_context=wrong_scope_digest), now=now)

    for changes in (
        {"key_fingerprint": digest("wrong")},
        {"public_key": "not-a-public-key"},
        {"alg": "ES256"},
        {"allowed_agent_scopes": ["resources:other"]},
        {"state": "INVALID"},
        {"not_before": (now + timedelta(minutes=1)).isoformat()},
    ):
        changed = deepcopy(raw)
        keys = cast(list[dict[str, object]], changed["signing_keys"])
        keys[0].update(changes)
        expected = (
            FenceUnavailable
            if changes.get("state") == "INVALID"
            or "key_fingerprint" in changes
            or "public_key" in changes
            else FenceRejected
        )
        with pytest.raises(expected):
            _snapshot(changed, requirement, now=now)


@pytest.mark.asyncio
async def test_client_snapshot_has_one_authoritative_matching_row(
    session_factory: async_sessionmaker[AsyncSession], identity_scope: IdentityScope
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    raw = await _payload(session_factory, identity_scope)
    requirement = _requirement(seed)

    inconsistent = deepcopy(raw)
    clients = cast(list[dict[str, object]], inconsistent["clients"])
    clients[0]["state"] = "REVOKED"
    clients[0]["revision"] = SECOND_REVISION
    clients[0]["revocation_revision"] = SECOND_REVISION
    clients[0]["revoked_at"] = datetime.now(UTC).isoformat()
    with pytest.raises(FenceUnavailable):
        _snapshot(inconsistent, requirement)

    duplicate = deepcopy(raw)
    duplicate_clients = cast(list[dict[str, object]], duplicate["clients"])
    duplicate_clients.append(deepcopy(duplicate_clients[0]))
    with pytest.raises(FenceUnavailable):
        _snapshot(duplicate, requirement)


@pytest.mark.asyncio
async def test_any_foreign_identity_fact_makes_the_snapshot_unavailable(
    session_factory: async_sessionmaker[AsyncSession], identity_scope: IdentityScope
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    material = public_key("foreign-scope-key")
    await register_successor_key(
        session_factory,
        seed,
        key_id="foreign-scope-key",
        public_material=material,
        fingerprint=public_key_fingerprint(material),
    )
    async with identity_transaction(session_factory, identity_scope) as session:
        await IdentityRepository(session).revoke_fact(
            tenant_id=seed.scope.tenant_id,
            caller_id=seed.scope.caller_id,
            subject_kind=IdentityFactKind.SIGNING_KEY,
            subject_issuer=seed.issuer,
            subject_id="foreign-scope-key",
            reason_code="KEY_RETIRED",
            operation_id=operation_id(),
            evidence_digest=digest("foreign-scope-key-revoked"),
        )
    raw = await _payload(session_factory, identity_scope)
    requirement = _requirement(seed)

    for name in (
        "clients",
        "issuer_scopes",
        "signing_keys",
        "sessions",
        "delegations",
        "revocations",
    ):
        changed = deepcopy(raw)
        first = cast(list[dict[str, object]], changed[name])[0]
        first["caller_id"] = "foreign-caller"
        with pytest.raises(FenceUnavailable):
            _snapshot(changed, requirement)

    foreign_client = deepcopy(raw)
    cast(dict[str, object], foreign_client["client"])["tenant_id"] = "foreign-tenant"
    with pytest.raises(FenceUnavailable):
        _snapshot(foreign_client, requirement)


@pytest.mark.asyncio
async def test_fence_delegation_defenses(
    session_factory: async_sessionmaker[AsyncSession], identity_scope: IdentityScope
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    raw = await _payload(session_factory, identity_scope)
    requirement = _requirement(seed)
    now = datetime.now(UTC)
    no_delegation = deepcopy(raw)
    no_delegation["delegations"] = []
    with pytest.raises(FenceUnavailable):
        _snapshot(no_delegation, requirement, now=now)
    mismatched = deepcopy(raw)
    cast(list[dict[str, object]], mismatched["delegations"])[0]["subject"] = "other-subject"
    with pytest.raises(FenceRejected):
        _snapshot(mismatched, requirement, now=now)

    context = requirement.actor_context
    other_scope = "resources:write"
    entry = replace(context.delegation_chain[0], scope_digest=scope_set_digest([other_scope]))
    scope_payload = deepcopy(raw)
    grant = cast(list[dict[str, object]], scope_payload["delegations"])[0]
    grant["allowed_scopes"] = [other_scope]
    grant["scope_digest"] = scope_set_digest([other_scope])
    with pytest.raises(FenceRejected):
        _snapshot(
            scope_payload,
            replace(requirement, actor_context=replace(context, delegation_chain=(entry,))),
            now=now,
        )
    for state, expected in (("INVALID", FenceUnavailable), ("REVOKED", FenceRejected)):
        changed = deepcopy(raw)
        cast(list[dict[str, object]], changed["delegations"])[0]["verification_key_state"] = state
        with pytest.raises(expected):
            _snapshot(changed, requirement, now=now)
    expired_payload = deepcopy(raw)
    expired = now - timedelta(seconds=1)
    cast(list[dict[str, object]], expired_payload["delegations"])[0]["expires_at"] = (
        expired.isoformat()
    )
    expired_entry = replace(context.delegation_chain[0], expires_at=expired)
    with pytest.raises(FenceRejected):
        _snapshot(
            expired_payload,
            replace(requirement, actor_context=replace(context, delegation_chain=(expired_entry,))),
            now=now,
        )


@pytest.mark.asyncio
async def test_fence_repository_failures_and_fence_order(
    application_engine: AsyncEngine,
    session_factory: async_sessionmaker[AsyncSession],
    identity_scope: IdentityScope,
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    raw = await _payload(session_factory, identity_scope)
    requirement = _requirement(seed)
    now = datetime.now(UTC)
    with pytest.raises(FenceUnavailable):
        fence_module._decision_from_raw([], requirement, now=now)
    with pytest.raises(FenceUnavailable):
        fence_module._decision_from_raw(raw, requirement, now=datetime(2026, 1, 1))
    arithmetic = deepcopy(raw)
    cast(dict[str, object], arithmetic["fence"])["fence_epoch"] = False
    with pytest.raises(FenceUnavailable):
        fence_module._decision_from_raw(arithmetic, requirement, now=now)
    sealed = seal_snapshot_payload(raw)
    sealed_decision = fence_module._decision_from_raw(sealed, requirement, now=now)
    assert sealed_decision.snapshot.snapshot_digest == sealed["snapshot_digest"]
    bad_digest = deepcopy(sealed)
    bad_digest["snapshot_digest"] = "sha256:" + "0" * 64
    with pytest.raises(FenceUnavailable):
        fence_module._decision_from_raw(bad_digest, requirement, now=now)
    async with session_factory() as unset_scope, unset_scope.begin():
        with pytest.raises(FenceUnavailable):
            await IdentityFenceRepository(unset_scope).get_current(requirement, now=now)
    async with identity_transaction(session_factory, identity_scope) as session:
        repository = IdentityFenceRepository(session, session_factory)
        current = await repository.get_current(requirement, now=now)
        future = FenceDecision(replace(current.snapshot, fence_epoch=2))
        with pytest.raises(FenceUnavailable):
            await repository.fresh_second_read(requirement, future, now=now)
        unreachable_engine = create_async_engine(
            "postgresql+asyncpg://identity_app:local-only-password@127.0.0.1:1/ars_persistence",
            poolclass=NullPool,
        )
        closed_factory = async_sessionmaker(unreachable_engine, expire_on_commit=False)
        with pytest.raises(FenceUnavailable):
            await IdentityFenceRepository(session, closed_factory).fresh_second_read(
                requirement, current, now=now
            )
        await unreachable_engine.dispose()


@pytest.mark.asyncio
async def test_revocation_records_are_complete_and_closed_to_fence(
    session_factory: async_sessionmaker[AsyncSession], identity_scope: IdentityScope
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    later_material = public_key("closure-key")
    await register_successor_key(
        session_factory,
        seed,
        key_id="closure-key",
        public_material=later_material,
        fingerprint=public_key_fingerprint(later_material),
    )
    await rotate_session(session_factory, seed, epoch="epoch-two")
    async with identity_transaction(session_factory, identity_scope) as session:
        await IdentityRepository(session).revoke_fact(
            tenant_id=seed.scope.tenant_id,
            caller_id=seed.scope.caller_id,
            subject_kind=IdentityFactKind.SIGNING_KEY,
            subject_issuer=seed.issuer,
            subject_id="closure-key",
            reason_code="KEY_COMPROMISE",
            operation_id=operation_id(),
            evidence_digest=digest("revoke-closure-key"),
        )
    raw = await _payload(session_factory, identity_scope)
    original_session = _actor(seed).session
    assert original_session is not None
    context = replace(original_session, epoch="epoch-two")
    actor_context = replace(_actor(seed), session=context)
    requirement = _requirement(seed, context=actor_context)
    base = _snapshot(raw, requirement)
    assert base.fence_epoch == FENCE_EPOCH_THREE
    revocations = cast(list[dict[str, object]], base.payload["revocations"])
    assert [item["fence_epoch"] for item in revocations] == [FENCE_EPOCH_TWO, FENCE_EPOCH_THREE]
    assert base.last_revocation_id == revocations[-1]["revocation_id"]

    wrong_last = deepcopy(raw)
    cast(dict[str, object], wrong_last["fence"])["last_revocation_id"] = revocations[0][
        "revocation_id"
    ]
    with pytest.raises(FenceUnavailable):
        _snapshot(wrong_last, requirement)
    gap = deepcopy(raw)
    cast(dict[str, object], gap["fence"])["fence_epoch"] = 4
    with pytest.raises(FenceUnavailable):
        _snapshot(gap, requirement)
    missing_record = deepcopy(raw)
    cast(list[dict[str, object]], missing_record["revocations"]).pop()
    with pytest.raises(FenceUnavailable):
        _snapshot(missing_record, requirement)
    invalid_uuid = deepcopy(raw)
    invalid_record = cast(list[dict[str, object]], invalid_uuid["revocations"])[0]
    invalid_record["revocation_id"] = "not-a-uuid"
    cast(dict[str, object], invalid_uuid["fence"])["last_revocation_id"] = "not-a-uuid"
    with pytest.raises(FenceUnavailable):
        _snapshot(invalid_uuid, requirement)
    terminal_mismatch = deepcopy(raw)
    closure_key = next(
        item
        for item in cast(list[dict[str, object]], terminal_mismatch["signing_keys"])
        if item["key_id"] == "closure-key"
    )
    closure_key["state"] = "ACTIVE"
    closure_key["revocation_revision"] = 0
    closure_key["revoked_at"] = None
    with pytest.raises(FenceUnavailable):
        _snapshot(terminal_mismatch, requirement)


@pytest.mark.asyncio
async def test_snapshot_fact_client_and_key_expiry_binding(
    session_factory: async_sessionmaker[AsyncSession], identity_scope: IdentityScope
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    raw = await _payload(session_factory, identity_scope)
    requirement = _requirement(seed)
    delegation = cast(list[dict[str, object]], raw["delegations"])[0]
    assert delegation["client_id"] == CLIENT_ID
    assert (
        datetime.fromisoformat(cast(str, delegation["verification_key_not_before"]))
        == seed.not_before
    )
    assert (
        datetime.fromisoformat(cast(str, delegation["verification_key_not_after"]))
        == seed.not_after
    )
    async with identity_transaction(session_factory, identity_scope) as session:
        with pytest.raises(IdentityConflict):
            await IdentityRepository(session).register_delegation(
                tenant_id=seed.scope.tenant_id,
                caller_id=seed.scope.caller_id,
                grant_ref="grant-too-long",
                issuer=seed.issuer,
                subject="subject-one",
                audience=AUDIENCE,
                client_id=CLIENT_ID,
                scopes=[READ_SCOPE],
                scope_digest=scope_set_digest([READ_SCOPE]),
                delegation_key_issuer=seed.issuer,
                delegation_key_id="key-one",
                delegation_key_fingerprint=seed.key_fingerprint,
                expires_at=seed.not_after + timedelta(seconds=1),
                operation_id=operation_id(),
                evidence_digest=digest("grant-too-long"),
            )
    wrong_session = deepcopy(raw)
    cast(list[dict[str, object]], wrong_session["sessions"])[0]["client_id"] = "other-client"
    with pytest.raises(FenceRejected):
        _snapshot(wrong_session, requirement)
    wrong_delegation = deepcopy(raw)
    cast(list[dict[str, object]], wrong_delegation["delegations"])[0]["client_id"] = "other-client"
    with pytest.raises(FenceRejected):
        _snapshot(wrong_delegation, requirement)
    async with identity_transaction(session_factory, identity_scope) as session:
        repository = IdentityRepository(session)
        caller = _caller(seed)
        key = await repository.get_signing_key(caller, seed.issuer, "key-one")
        session_fact = await repository.get_session(
            caller, SessionIdentity(SESSION_ISSUER, SESSION_ID, "epoch-one")
        )
        delegation_fact_value = await repository.get_delegation(
            caller, _actor(seed).delegation_chain[0]
        )
        issuer_scope = await repository.get_issuer_scopes(caller, seed.issuer)
    assert key is not None
    assert session_fact is not None and session_fact.client_id == CLIENT_ID
    assert delegation_fact_value is not None
    assert delegation_fact_value.client_id == CLIENT_ID
    assert issuer_scope is not None and issuer_scope.issuer == seed.issuer
    async with session_factory() as unset_scope, unset_scope.begin():
        with pytest.raises(IdentityFactRejected):
            await IdentityRepository(unset_scope).get_signing_key(
                _caller(seed), seed.issuer, "key-one"
            )


@pytest.mark.asyncio
async def test_signing_key_lookup_is_scoped_by_issuer_and_recomputes_fingerprint(
    session_factory: async_sessionmaker[AsyncSession], identity_scope: IdentityScope
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    second_issuer = "https://second-issuer.example.test"
    second_material = public_key("second-issuer-key")
    second_fingerprint = public_key_fingerprint(second_material)
    now = datetime.now(UTC)
    async with identity_transaction(session_factory, identity_scope) as session:
        repository = IdentityRepository(session)
        await repository.register_issuer_scope(
            tenant_id=seed.scope.tenant_id,
            caller_id=seed.scope.caller_id,
            issuer=second_issuer,
            scopes=[READ_SCOPE],
            scope_digest=scope_set_digest([READ_SCOPE]),
            not_before=now - timedelta(minutes=1),
            not_after=now + timedelta(hours=2),
            operation_id=operation_id(),
            evidence_digest=digest("second-issuer"),
        )
        await repository.register_signing_key(
            tenant_id=seed.scope.tenant_id,
            caller_id=seed.scope.caller_id,
            issuer=second_issuer,
            key_id="key-one",
            public_key=second_material,
            key_fingerprint=second_fingerprint,
            allowed_client_ids=[CLIENT_ID],
            allowed_audiences=[AUDIENCE],
            allowed_workspaces=["workspace-one"],
            allowed_end_user_issuers=["https://users.example.test"],
            allowed_agent_ids=[AGENT_ID],
            allowed_agent_scopes=[READ_SCOPE],
            allowed_session_issuers=[SESSION_ISSUER],
            session_mode=SessionMode.CALLER_ASSERTED,
            not_before=now - timedelta(minutes=1),
            not_after=now + timedelta(minutes=90),
            operation_id=operation_id(),
            evidence_digest=digest("second-issuer-key"),
        )
        caller = _caller(seed)
        first = await repository.get_signing_key(caller, seed.issuer, "key-one")
        second = await repository.get_signing_key(caller, second_issuer, "key-one")
    assert first is not None and first.issuer == seed.issuer
    assert second is not None and second.issuer == second_issuer
    raw = await _payload(session_factory, identity_scope)
    tampered = deepcopy(cast(list[dict[str, object]], raw["signing_keys"])[0])
    tampered["key_fingerprint"] = digest("tampered-fingerprint")
    with pytest.raises(repository_module.IdentityRepositoryUnavailable):
        repository_module.signing_key_fact(tampered)
    async with identity_transaction(session_factory, identity_scope) as session:
        repository = IdentityRepository(session)
        with pytest.raises(IdentityFactRejected):
            await repository.register_signing_key(
                session_mode=SessionMode.CALLER_ASSERTED,
                public_key=None,
                key_fingerprint=None,
            )
        with pytest.raises(IdentityFactRejected):
            await repository.register_signing_key(
                tenant_id=seed.scope.tenant_id,
                caller_id=seed.scope.caller_id,
                issuer=seed.issuer,
                key_id="mismatch-key",
                public_key=public_key("mismatch"),
                key_fingerprint=digest("wrong-fingerprint"),
                allowed_client_ids=[CLIENT_ID],
                allowed_audiences=[AUDIENCE],
                allowed_workspaces=["workspace-one"],
                allowed_end_user_issuers=["https://users.example.test"],
                allowed_agent_ids=[AGENT_ID],
                allowed_agent_scopes=[READ_SCOPE],
                allowed_session_issuers=[SESSION_ISSUER],
                session_mode=SessionMode.CALLER_ASSERTED,
                not_before=now - timedelta(minutes=1),
                not_after=now + timedelta(minutes=30),
                operation_id=operation_id(),
                evidence_digest=digest("mismatch-key"),
            )


def test_revocation_primitive_rejects_any_foreign_scope() -> None:
    _, requirement = _caller_only_payload()
    caller = requirement.caller
    with pytest.raises(ValueError):
        revocation_module._object([], frozenset({"required"}))
    with pytest.raises(ValueError):
        revocation_module._text("")
    with pytest.raises(ValueError):
        revocation_module._time(1)
    with pytest.raises(ValueError):
        revocation_module._time("not-a-time")
    with pytest.raises(ValueError):
        revocation_module._facts({}, "revocations", caller)
    with pytest.raises(ValueError):
        revocation_module._facts({"revocations": [1]}, "revocations", caller)
    with pytest.raises(ValueError):
        revocation_module._uuid(str(uuid4()).upper())
    with pytest.raises(ValueError):
        revocation_module._facts(
            {
                "revocations": [
                    {
                        "tenant_id": caller.tenant_id,
                        "caller_id": caller.caller_id,
                        "id": "own",
                    },
                    {
                        "tenant_id": caller.tenant_id,
                        "caller_id": "other",
                        "id": "foreign",
                    },
                ]
            },
            "revocations",
            caller,
        )
    with pytest.raises(ValueError):
        revocation_module._validate_revoked_subject(
            {"clients": []},
            {
                "subject_kind": "CALLER_CLIENT",
                "subject_issuer": "issuer-other",
                "subject_id": caller.client_id,
                "fact_revision": SECOND_REVISION,
                "reason_code": "CLIENT_DISABLED",
            },
            caller,
        )


def _chain_revocation_mutations(raw: dict[str, object]) -> list[dict[str, object]]:
    original = cast(list[dict[str, object]], deepcopy(raw["revocations"]))[0]
    record = cast(dict[str, object], deepcopy(raw["fence"]))
    mutations: list[dict[str, object]] = []
    duplicate = deepcopy(original)
    mutations.append(
        {
            "revocations": [duplicate, deepcopy(duplicate)],
            "fence": {**record, "fence_epoch": 2, "last_revocation_id": duplicate["revocation_id"]},
        }
    )
    invalid_epoch = deepcopy(original)
    invalid_epoch["fence_epoch"] = 1
    mutations.append({"revocations": [invalid_epoch], "fence": record})
    invalid_digest = deepcopy(original)
    invalid_digest["evidence_digest"] = "not-a-digest"
    mutations.append({"revocations": [invalid_digest], "fence": record})
    non_string_last = deepcopy(raw)
    cast(dict[str, object], non_string_last["fence"])["last_revocation_id"] = None
    mutations.append(non_string_last)
    missing_last_record = deepcopy(raw)
    cast(dict[str, object], missing_last_record["fence"])["last_revocation_id"] = str(uuid4())
    mutations.append(missing_last_record)
    no_records = deepcopy(raw)
    no_records["revocations"] = []
    cast(dict[str, object], no_records["fence"])["fence_epoch"] = 1
    mutations.append(no_records)
    return mutations


def _subject_revocation_mutations(raw: dict[str, object]) -> list[dict[str, object]]:
    mutations: list[dict[str, object]] = []
    unknown_kind = deepcopy(raw)
    unknown_record = cast(list[dict[str, object]], unknown_kind["revocations"])[0]
    unknown_record["subject_kind"] = "UNKNOWN"
    unknown_record["reason_code"] = "ADMIN_REVOKE"
    unknown_record["session_id"] = None
    unknown_record["session_epoch"] = None
    mutations.append(unknown_kind)
    wrong_rotation_kind = deepcopy(raw)
    cast(list[dict[str, object]], wrong_rotation_kind["revocations"])[0]["subject_kind"] = (
        "SIGNING_KEY"
    )
    mutations.append(wrong_rotation_kind)
    rotation_metadata_on_nonrotation = deepcopy(raw)
    cast(list[dict[str, object]], rotation_metadata_on_nonrotation["revocations"])[0][
        "reason_code"
    ] = "ADMIN_REVOKE"
    mutations.append(rotation_metadata_on_nonrotation)
    malformed_rotation = deepcopy(raw)
    rotation = cast(list[dict[str, object]], malformed_rotation["revocations"])[0]
    rotation["session_epoch"] = ""
    mutations.append(malformed_rotation)
    mismatched_rotation_subject = deepcopy(raw)
    rotation_subject = cast(list[dict[str, object]], mismatched_rotation_subject["revocations"])[0]
    rotation_subject["subject_id"] = "other-session"
    mutations.append(mismatched_rotation_subject)
    missing_session = deepcopy(raw)
    missing_session["sessions"] = []
    mutations.append(missing_session)
    return mutations


@pytest.mark.asyncio
async def test_revocation_helper_rejects_malformed_chains_and_scope_leaks(
    session_factory: async_sessionmaker[AsyncSession], identity_scope: IdentityScope
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    await rotate_session(session_factory, seed, epoch="epoch-two")
    raw = await _payload(session_factory, identity_scope)
    caller = _caller(seed)
    assert revocation_module.validate_revocation_chain(raw, caller) == (
        FENCE_EPOCH_TWO,
        cast(list[dict[str, object]], raw["revocations"])[0]["revocation_id"],
    )
    mutations = _chain_revocation_mutations(raw) + _subject_revocation_mutations(raw)

    for changed in mutations:
        payload = deepcopy(raw)
        payload.update(changed)
        with pytest.raises(ValueError):
            revocation_module.validate_revocation_chain(payload, caller)


@pytest.mark.asyncio
async def test_revocation_helper_accepts_scoped_client_terminal_record(
    session_factory: async_sessionmaker[AsyncSession], identity_scope: IdentityScope
) -> None:
    seed = await seed_identity(session_factory, identity_scope)
    await rotate_session(session_factory, seed, epoch="epoch-two")
    raw = await _payload(session_factory, identity_scope)
    caller = _caller(seed)
    original = cast(list[dict[str, object]], deepcopy(raw["revocations"]))[0]
    client_revoked = deepcopy(raw)
    revoked_at = datetime.now(UTC).isoformat()
    for client in (
        cast(dict[str, object], client_revoked["client"]),
        cast(list[dict[str, object]], client_revoked["clients"])[0],
    ):
        client["state"] = "REVOKED"
        client["revision"] = 2
        client["revocation_revision"] = 2
        client["revoked_at"] = revoked_at
    client_record = deepcopy(original)
    client_record.update(
        {
            "subject_kind": "CALLER_CLIENT",
            "subject_issuer": CLIENT_ID,
            "subject_id": CLIENT_ID,
            "reason_code": "CLIENT_DISABLED",
            "fact_revision": 2,
            "session_id": None,
            "session_epoch": None,
        }
    )
    client_revoked["revocations"] = [client_record]
    cast(dict[str, object], client_revoked["fence"])["last_revocation_id"] = client_record[
        "revocation_id"
    ]
    assert revocation_module.validate_revocation_chain(client_revoked, caller)[0] == FENCE_EPOCH_TWO

    issuer_mismatch = deepcopy(client_revoked)
    cast(list[dict[str, object]], issuer_mismatch["revocations"])[0]["subject_issuer"] = (
        "other-client"
    )
    with pytest.raises(ValueError, match="invalid revocation chain"):
        revocation_module.validate_revocation_chain(issuer_mismatch, caller)
