from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import timedelta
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
from ars.domains.mcp.application.ports import StoredSnapshot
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

    async def current_key(self, key_id: str) -> SigningKey | None:
        if self._key is not None and self._key.key_id == key_id:
            return self._key
        return None

    async def active_key(self) -> SigningKey | None:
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
) -> CandidateRequest:
    return CandidateRequest(
        workspace_id="ws-1",
        bindings=bindings if bindings is not None else (_binding(),),
        discovered=discovered,
        config=ViewConfig(exposure_config_revision=2, alias_config_revision=3),
        migration_approval_evidence="ticket-42",
        previous=previous,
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
