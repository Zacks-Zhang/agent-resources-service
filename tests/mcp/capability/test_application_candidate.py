from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import datetime, timedelta
from typing import cast

import pytest
from mcp.capability.capability_support import NOW, key_pair, make_key, make_snapshot

from ars.domains.mcp.application.candidate import (
    CandidateRequest,
    OriginalLocatorAliasPolicy,
    SigningContext,
    SnapshotCandidateBuilder,
)
from ars.domains.mcp.application.config import ViewConfig
from ars.domains.mcp.application.errors import CandidateInvalid
from ars.domains.mcp.application.ports import SnapshotCandidate, StoredSnapshot
from ars.domains.mcp.domain.catalog import (
    CapabilityKind,
    DiscoveredCapability,
    SourceBinding,
    SourceType,
)
from ars.domains.mcp.domain.errors import (
    AliasConflict,
    SigningKeyUnusable,
    SourceLocatorDuplicate,
)
from ars.domains.mcp.domain.keys import KeyState, SigningKey
from ars.domains.mcp.domain.signing import JwsSnapshotSigner

_UNSET = object()


class FakeKeys:
    def __init__(self, key: SigningKey | None) -> None:
        self._key = key
        self.appended: list[tuple[SigningKey, object, SigningKey | None]] = []
        self.last_now: datetime | None = None

    async def current_key(self, key_id: str) -> SigningKey | None:
        if self._key is not None and self._key.key_id == key_id:
            return self._key
        return None

    async def active_key(self, *, now: datetime) -> SigningKey | None:
        self.last_now = now
        return self._key

    async def append_key(self, key, event, *, previous):  # noqa: ANN001
        self.appended.append((key, event, previous))

    async def replay(self, key_id: str, *, after_revision: int, limit: int):
        return ()


class FakePrivateKeys:
    def __init__(self, private_jwk: Mapping[str, object] | None) -> None:
        self._private_jwk = private_jwk

    async def private_jwk(self, key_id: str, key_revision: int):
        return self._private_jwk


class FixedClock:
    def now(self):
        return NOW


class PrefixAliasPolicy:
    def public_name(self, *, binding_id: str, capability_kind, original_locator: str) -> str:
        return f"{binding_id}/{original_locator}"


class FixedAliasPolicy:
    def __init__(self, public_name: str) -> None:
        self._public_name = public_name

    def public_name(self, *, binding_id: str, capability_kind, original_locator: str) -> str:
        return self._public_name


class BindingAliasPolicy:
    def __init__(self, public_names: Mapping[str, str]) -> None:
        self._public_names = public_names

    def public_name(self, *, binding_id: str, capability_kind, original_locator: str) -> str:
        return self._public_names[binding_id]


def _builder(
    *,
    key: SigningKey | None = None,
    private_jwk: Mapping[str, object] | None | object = _UNSET,
    aliases=None,
    active: bool = True,
) -> tuple[SnapshotCandidateBuilder, FakeKeys, SigningKey | None]:
    private, public = key_pair()
    resolved_key = key if key is not None else make_key()
    if key is None:
        resolved_key = SigningKey(
            key_id=resolved_key.key_id,
            key_revision=1,
            public_key_jwk=dict(public),
            state=KeyState.ACTIVE,
            not_before=NOW - timedelta(days=1),
            not_after=NOW + timedelta(days=1),
        )
    keys = FakeKeys(resolved_key if active else None)
    builder = SnapshotCandidateBuilder(
        signing=SigningContext(
            keys=keys,
            private_keys=FakePrivateKeys(
                cast(Mapping[str, object], private if private_jwk is _UNSET else private_jwk)
            ),
            signer=JwsSnapshotSigner(),
            clock=FixedClock(),
        ),
        aliases=aliases or OriginalLocatorAliasPolicy(),
    )
    return builder, keys, resolved_key if active else None


def _binding(binding_id: str = "binding-1", revision: str = "1") -> SourceBinding:
    return SourceBinding(
        binding_id=binding_id,
        binding_revision=revision,
        source_type=SourceType.UPSTREAM_SERVER,
    )


def _discovered(
    *,
    binding_id: str = "binding-1",
    revision: str = "1",
    locator: str = "tool://alpha",
    kind: CapabilityKind = CapabilityKind.TOOL,
) -> DiscoveredCapability:
    return DiscoveredCapability(
        binding_id=binding_id,
        binding_revision=revision,
        source_type=SourceType.UPSTREAM_SERVER,
        capability_kind=kind,
        original_locator=locator,
        descriptor={"name": locator},
    )


def _request(
    *,
    discovered: Sequence[DiscoveredCapability],
    bindings: Sequence[SourceBinding] | None = None,
    previous: StoredSnapshot | None = None,
    approval_evidence: str | None = "ticket-42",
) -> CandidateRequest:
    return CandidateRequest(
        workspace_id="ws-1",
        bindings=bindings if bindings is not None else (_binding(),),
        discovered=discovered,
        config=ViewConfig(exposure_config_revision=2, alias_config_revision=3),
        migration_approval_evidence=approval_evidence,
        previous=previous,
    )


def _stored(candidate: SnapshotCandidate) -> StoredSnapshot:
    return StoredSnapshot(
        snapshot=make_snapshot(candidate.mappings),
        mappings=candidate.mappings,
        alias_entries=candidate.alias_entries,
        migrations=(),
    )


async def _replace(
    builder: SnapshotCandidateBuilder,
    first: SnapshotCandidate,
    discovered: Sequence[DiscoveredCapability],
    bindings: Sequence[SourceBinding],
    approval_evidence: str | None = "ticket-42",
) -> SnapshotCandidate:
    return await builder.build(
        _request(
            discovered=discovered,
            bindings=bindings,
            previous=_stored(first),
            approval_evidence=approval_evidence,
        )
    )


@pytest.mark.asyncio
async def test_build_signs_a_verifiable_candidate() -> None:
    builder, _, key = _builder()
    candidate = await builder.build(_request(discovered=(_discovered(),)))

    assert candidate.snapshot_digest.startswith("sha256:")
    assert candidate.alias_map_digest.startswith("sha256:")
    assert candidate.source_set_digest.startswith("sha256:")
    assert candidate.migrations == ()
    assert candidate.mappings[0].public_name == "tool://alpha"
    snapshot = replace(
        make_snapshot(candidate.mappings),
        alias_map_digest=candidate.alias_map_digest,
        source_set_digest=candidate.source_set_digest,
        view_signature=candidate.view_signature,
    )
    assert key is not None
    verified = JwsSnapshotSigner().verify(
        candidate.view_signature,
        snapshot=snapshot,
        key=key,
        now=NOW,
    )
    assert verified.envelope.snapshot_digest == candidate.snapshot_digest


@pytest.mark.asyncio
async def test_mapping_identity_ignores_binding_revision_but_not_locator() -> None:
    builder, _, _ = _builder()
    first = await builder.build(_request(discovered=(_discovered(revision="1"),)))
    upgraded = await builder.build(
        _request(
            discovered=(_discovered(revision="2"),),
            bindings=(_binding(revision="2"),),
        )
    )
    relocated = await builder.build(_request(discovered=(_discovered(locator="tool://beta"),)))

    assert first.mappings[0].mapping_id == upgraded.mappings[0].mapping_id
    assert relocated.mappings[0].mapping_id != first.mappings[0].mapping_id


@pytest.mark.asyncio
async def test_public_alias_conflict_rejects_the_candidate() -> None:
    builder, _, _ = _builder()
    discovered = (
        _discovered(binding_id="binding-1"),
        _discovered(binding_id="binding-2"),
    )
    bindings = (_binding("binding-1"), _binding("binding-2"))

    with pytest.raises(AliasConflict):
        await builder.build(_request(discovered=discovered, bindings=bindings))


@pytest.mark.asyncio
async def test_custom_alias_policy_lets_two_bindings_share_a_locator() -> None:
    builder, _, _ = _builder(aliases=PrefixAliasPolicy())
    discovered = (
        _discovered(binding_id="binding-1"),
        _discovered(binding_id="binding-2"),
    )
    bindings = (_binding("binding-1"), _binding("binding-2"))

    candidate = await builder.build(_request(discovered=discovered, bindings=bindings))

    assert {mapping.public_name for mapping in candidate.mappings} == {
        "binding-1/tool://alpha",
        "binding-2/tool://alpha",
    }


@pytest.mark.asyncio
async def test_duplicate_source_locator_is_rejected() -> None:
    builder, _, _ = _builder(aliases=PrefixAliasPolicy())
    discovered = (_discovered(), _discovered())

    with pytest.raises(SourceLocatorDuplicate):
        await builder.build(_request(discovered=discovered))


@pytest.mark.asyncio
async def test_unknown_or_mismatched_binding_is_rejected() -> None:
    builder, _, _ = _builder()
    with pytest.raises(CandidateInvalid):
        await builder.build(_request(discovered=(_discovered(binding_id="other"),)))
    with pytest.raises(CandidateInvalid):
        await builder.build(_request(discovered=(_discovered(revision="9"),)))


@pytest.mark.asyncio
async def test_migration_is_recorded_when_identity_changes() -> None:
    builder, _, _ = _builder(aliases=FixedAliasPolicy("alpha"))
    first = await builder.build(_request(discovered=(_discovered(),)))
    previous = StoredSnapshot(
        snapshot=make_snapshot(first.mappings),
        mappings=first.mappings,
        alias_entries=first.alias_entries,
        migrations=(),
    )
    moved = await builder.build(
        _request(discovered=(_discovered(locator="tool://beta"),), previous=previous)
    )

    assert len(moved.migrations) == 1
    migration = moved.migrations[0]
    assert migration.from_mapping_id == first.mappings[0].mapping_id
    assert migration.to_mapping_id == moved.mappings[0].mapping_id
    assert migration.effective_snapshot_revision == previous.snapshot.snapshot_revision + 1
    assert migration.approval_evidence == "ticket-42"


@pytest.mark.asyncio
async def test_unchanged_catalog_records_no_migration() -> None:
    builder, _, _ = _builder()
    first = await builder.build(_request(discovered=(_discovered(),)))
    previous = StoredSnapshot(
        snapshot=make_snapshot(first.mappings),
        mappings=first.mappings,
        alias_entries=first.alias_entries,
        migrations=(),
    )

    refreshed = await builder.build(_request(discovered=(_discovered(),), previous=previous))

    assert refreshed.migrations == ()


@pytest.mark.asyncio
async def test_locator_change_records_migration_under_default_alias_policy() -> None:
    builder, _, _ = _builder()
    first = await builder.build(_request(discovered=(_discovered(),)))
    previous = StoredSnapshot(
        snapshot=make_snapshot(first.mappings),
        mappings=first.mappings,
        alias_entries=first.alias_entries,
        migrations=(),
    )

    moved = await builder.build(
        _request(discovered=(_discovered(locator="tool://beta"),), previous=previous)
    )

    assert len(moved.migrations) == 1
    assert moved.migrations[0].from_mapping_id == first.mappings[0].mapping_id
    assert moved.migrations[0].to_mapping_id == moved.mappings[0].mapping_id


@pytest.mark.asyncio
async def test_split_mappings_do_not_duplicate_a_migration() -> None:
    builder, _, _ = _builder()
    first = await builder.build(_request(discovered=(_discovered(),)))
    previous = StoredSnapshot(
        snapshot=make_snapshot(first.mappings),
        mappings=first.mappings,
        alias_entries=first.alias_entries,
        migrations=(),
    )

    split = await builder.build(
        _request(
            discovered=(_discovered(locator="tool://beta"), _discovered(locator="tool://gamma")),
            previous=previous,
        )
    )

    assert len(split.migrations) == 1


@pytest.mark.asyncio
async def test_new_binding_without_history_records_no_migration() -> None:
    builder, _, _ = _builder()
    first = await builder.build(_request(discovered=(_discovered(),)))
    previous = StoredSnapshot(
        snapshot=make_snapshot(first.mappings),
        mappings=first.mappings,
        alias_entries=first.alias_entries,
        migrations=(),
    )

    added = await builder.build(
        _request(
            discovered=(_discovered(binding_id="binding-2", locator="tool://beta"),),
            bindings=(_binding(), _binding("binding-2")),
            previous=previous,
        )
    )

    assert added.migrations == ()


@pytest.mark.asyncio
async def test_binding_replacement_records_migration() -> None:
    builder, _, _ = _builder()
    first = await builder.build(_request(discovered=(_discovered(),)))
    previous = _stored(first)
    replaced = await _replace(
        builder, first, (_discovered(binding_id="binding-2"),), (_binding("binding-2"),)
    )

    assert len(replaced.migrations) == 1
    migration = replaced.migrations[0]
    assert migration.from_mapping_id == first.mappings[0].mapping_id
    assert migration.to_mapping_id == replaced.mappings[0].mapping_id
    assert migration.reason == "binding_replaced"
    assert migration.effective_snapshot_revision == previous.snapshot.snapshot_revision + 1
    assert migration.approval_evidence == "ticket-42"


@pytest.mark.asyncio
async def test_binding_replacement_multi_capability_records_each_migration() -> None:
    builder, _, _ = _builder()
    old_discovered = (_discovered(locator="tool://alpha"), _discovered(locator="tool://beta"))
    first = await builder.build(_request(discovered=old_discovered))
    replaced = await _replace(
        builder,
        first,
        (
            _discovered(binding_id="binding-2", locator="tool://beta"),
            _discovered(binding_id="binding-2", locator="tool://alpha"),
        ),
        (_binding("binding-2"),),
    )

    old_by_locator = {item.original_locator: item.mapping_id for item in first.mappings}
    new_by_locator = {item.original_locator: item.mapping_id for item in replaced.mappings}
    assert len(replaced.migrations) == len(old_by_locator)
    assert {item.reason for item in replaced.migrations} == {"binding_replaced"}
    assert {item.from_mapping_id: item.to_mapping_id for item in replaced.migrations} == {
        old_by_locator[locator]: new_by_locator[locator] for locator in old_by_locator
    }
    from_order = [str(item.from_mapping_id) for item in replaced.migrations]
    assert from_order == sorted(from_order)


@pytest.mark.asyncio
async def test_binding_replacement_with_new_capability_records_only_replaced() -> None:
    builder, _, _ = _builder()
    first = await builder.build(_request(discovered=(_discovered(),)))
    replaced = await _replace(
        builder,
        first,
        (
            _discovered(binding_id="binding-2"),
            _discovered(binding_id="binding-2", locator="tool://gamma"),
        ),
        (_binding("binding-2"),),
    )

    alpha = next(item for item in replaced.mappings if item.original_locator == "tool://alpha")
    assert len(replaced.migrations) == 1
    assert replaced.migrations[0].from_mapping_id == first.mappings[0].mapping_id
    assert replaced.migrations[0].to_mapping_id == alpha.mapping_id


@pytest.mark.asyncio
async def test_binding_replacement_with_different_locator_records_no_migration() -> None:
    builder, _, _ = _builder()
    first = await builder.build(_request(discovered=(_discovered(),)))
    replaced = await _replace(
        builder,
        first,
        (_discovered(binding_id="binding-2", locator="tool://beta"),),
        (_binding("binding-2"),),
    )

    assert replaced.migrations == ()


@pytest.mark.asyncio
async def test_partial_binding_retention_does_not_infer_replacement() -> None:
    builder, _, _ = _builder()
    first = await builder.build(
        _request(
            discovered=(_discovered(locator="tool://alpha"), _discovered(locator="tool://beta"))
        )
    )
    retained = await _replace(
        builder,
        first,
        (
            _discovered(locator="tool://beta"),
            _discovered(binding_id="binding-2", locator="tool://alpha"),
        ),
        (_binding(), _binding("binding-2")),
    )

    assert retained.migrations == ()


@pytest.mark.asyncio
async def test_existing_binding_reusing_locator_is_not_a_replacement() -> None:
    builder, _, _ = _builder()
    first = await builder.build(
        _request(
            discovered=(
                _discovered(binding_id="binding-1", locator="tool://alpha"),
                _discovered(binding_id="binding-2", locator="tool://gamma"),
            ),
            bindings=(_binding("binding-1"), _binding("binding-2")),
        )
    )
    reused = await _replace(
        builder,
        first,
        (
            _discovered(binding_id="binding-2", locator="tool://gamma"),
            _discovered(binding_id="binding-2", locator="tool://alpha"),
        ),
        (_binding("binding-2"),),
    )

    assert reused.migrations == ()


@pytest.mark.asyncio
async def test_binding_replacement_prefers_same_public_alias_and_deterministic_candidate() -> None:
    aliases = BindingAliasPolicy({"binding-1": "a", "binding-2": "b", "binding-3": "a"})
    builder, _, _ = _builder(aliases=aliases)
    first = await builder.build(_request(discovered=(_discovered(),)))
    preferred = await _replace(
        builder,
        first,
        (_discovered(binding_id="binding-2"), _discovered(binding_id="binding-3")),
        (_binding("binding-2"), _binding("binding-3")),
    )

    expected = next(item for item in preferred.mappings if item.binding_id == "binding-3")
    assert len(preferred.migrations) == 1
    assert preferred.migrations[0].to_mapping_id == expected.mapping_id

    aliases = BindingAliasPolicy({"binding-1": "old", "binding-2": "b", "binding-3": "c"})
    builder, _, _ = _builder(aliases=aliases)
    first = await builder.build(_request(discovered=(_discovered(),)))
    forward = await _replace(
        builder,
        first,
        (_discovered(binding_id="binding-2"), _discovered(binding_id="binding-3")),
        (_binding("binding-2"), _binding("binding-3")),
    )
    backward = await _replace(
        builder,
        first,
        (_discovered(binding_id="binding-3"), _discovered(binding_id="binding-2")),
        (_binding("binding-3"), _binding("binding-2")),
    )

    candidates = sorted((item.mapping_id for item in forward.mappings), key=str)
    assert forward.migrations[0].to_mapping_id == candidates[0]
    assert backward.migrations[0].to_mapping_id == candidates[0]


@pytest.mark.asyncio
async def test_binding_replacement_deduplicates_candidates_and_sorts_removed() -> None:
    aliases = BindingAliasPolicy({"binding-1": "one", "binding-2": "two", "binding-3": "three"})
    builder, _, _ = _builder(aliases=aliases)
    first = await builder.build(
        _request(
            discovered=(
                _discovered(binding_id="binding-1"),
                _discovered(binding_id="binding-2"),
            ),
            bindings=(_binding("binding-1"), _binding("binding-2")),
        )
    )
    replaced = await _replace(
        builder,
        first,
        (_discovered(binding_id="binding-3"),),
        (_binding("binding-3"),),
    )

    old_ids = sorted((item.mapping_id for item in first.mappings), key=str)
    assert len(replaced.migrations) == 1
    assert replaced.migrations[0].from_mapping_id == old_ids[0]
    assert replaced.migrations[0].to_mapping_id == replaced.mappings[0].mapping_id


@pytest.mark.asyncio
async def test_binding_replacement_approval_evidence_is_not_autofilled() -> None:
    builder, _, _ = _builder()
    first = await builder.build(_request(discovered=(_discovered(),)))
    replaced = await _replace(
        builder,
        first,
        (_discovered(binding_id="binding-2"),),
        (_binding("binding-2"),),
        None,
    )

    assert len(replaced.migrations) == 1
    assert replaced.migrations[0].reason == "binding_replaced"
    assert replaced.migrations[0].approval_evidence is None


@pytest.mark.asyncio
async def test_missing_active_key_or_private_key_fails_closed() -> None:
    builder, _, _ = _builder(active=False)
    with pytest.raises(SigningKeyUnusable):
        await builder.build(_request(discovered=(_discovered(),)))

    builder, _, _ = _builder(private_jwk=None)
    with pytest.raises(SigningKeyUnusable):
        await builder.build(_request(discovered=(_discovered(),)))


@pytest.mark.asyncio
async def test_retiring_key_cannot_sign_a_new_candidate() -> None:
    key = make_key()
    retiring = SigningKey(
        key_id=key.key_id,
        key_revision=1,
        public_key_jwk=dict(key.public_key_jwk),
        state=KeyState.RETIRING,
        not_before=key.not_before,
        not_after=key.not_after,
        retire_at=NOW - timedelta(seconds=1),
    )
    builder, _, _ = _builder(key=retiring)

    with pytest.raises(SigningKeyUnusable):
        await builder.build(_request(discovered=(_discovered(),)))


@pytest.mark.asyncio
async def test_single_active_key_outside_window_passes_clock_now_and_keeps_message() -> None:
    key = make_key()
    outside = SigningKey(
        key_id=key.key_id,
        key_revision=1,
        public_key_jwk=dict(key.public_key_jwk),
        state=KeyState.ACTIVE,
        not_before=NOW + timedelta(hours=1),
        not_after=NOW + timedelta(days=1),
    )
    builder, keys, _ = _builder(key=outside)

    with pytest.raises(
        SigningKeyUnusable, match="active signing key is outside its signing window"
    ):
        await builder.build(_request(discovered=(_discovered(),)))

    assert keys.last_now == NOW


@pytest.mark.asyncio
async def test_empty_catalog_still_produces_a_signed_candidate() -> None:
    builder, _, _ = _builder()

    candidate = await builder.build(_request(discovered=()))

    assert candidate.mappings == ()
    assert candidate.alias_entries == ()
    assert candidate.snapshot_digest.startswith("sha256:")


def test_original_locator_alias_policy_returns_locator() -> None:
    policy = OriginalLocatorAliasPolicy()

    assert (
        policy.public_name(
            binding_id="binding-1",
            capability_kind=CapabilityKind.TOOL,
            original_locator="tool://alpha",
        )
        == "tool://alpha"
    )
