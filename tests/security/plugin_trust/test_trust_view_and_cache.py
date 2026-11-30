from __future__ import annotations

from copy import deepcopy
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from ars.plugin_runtime.trust import (
    DecisionCacheKey,
    EventStatus,
    RevocationIndex,
    SignatureVerifier,
    TrustDecision,
    TrustDecisionCache,
    TrustEventConsumer,
    TrustScope,
    TrustUnavailable,
    TrustViewGuard,
)

NOW = datetime(2026, 11, 30, 0, 0, 0, tzinfo=UTC)
VIEW_REVISION_TWO = 2
VIEW_REVISION_THREE = 3
VIEW_REVISION_FOUR = 4


class FakeVerifier(SignatureVerifier):
    def __init__(self, *, valid: bool = True) -> None:
        self.valid = valid
        self.calls = 0

    def verify_registry_view(self, payload: dict[str, Any], signature: str) -> bool:
        self.calls += 1
        return (
            self.valid and signature == "header.payload.signature" and payload["view_revision"] > 0
        )

    def verify_policy(self, policy: dict[str, Any], signer_anchor_id: str, signature: str) -> bool:
        return (
            self.valid
            and signer_anchor_id == policy["signer_anchor_id"]
            and signature == policy["policy_signature"]
        )


def _revocation(**options: Any) -> dict[str, Any]:
    scope_type = options.get("scope_type", "SYSTEM")
    scope_id = options.get("scope_id", "SYSTEM")
    subject_type = options.get("subject_type", "ARTIFACT")
    subject_id = options.get("subject_id", "plugin-a")
    plugin_id = options.get("plugin_id", "plugin-a")
    artifact_digest = options.get("artifact_digest", "sha256:" + "a" * 64)
    anchor_fingerprint = options.get("anchor_fingerprint")
    effective_at = options.get("effective_at", "2026-11-30T00:00:00Z")
    sequence = options.get("sequence", 2)
    return {
        "revocation_id": f"revocation-{scope_type}-{sequence}",
        "scope_type": scope_type,
        "scope_id": scope_id,
        "subject_type": subject_type,
        "subject_id": subject_id,
        "plugin_id": plugin_id,
        "artifact_digest": artifact_digest,
        "anchor_fingerprint": anchor_fingerprint,
        "reason": "ARTIFACT_COMPROMISE" if subject_type == "ARTIFACT" else "KEY_COMPROMISE",
        "evidence_ref": f"audit:{sequence}",
        "recorded_at": effective_at,
        "effective_at": effective_at,
        "trust_seq": sequence,
        "request_id": f"request-{sequence}",
        "created_by": "admin-1",
    }


def _view(
    revision: int = 2,
    *,
    issued_at: datetime = NOW,
    expires_at: datetime | None = None,
    index: RevocationIndex | None = None,
) -> dict[str, Any]:
    built = index or RevocationIndex.build([_revocation()], revision)
    return {
        "view_schema_version": 1,
        "view_revision": revision,
        "issued_at": issued_at.isoformat().replace("+00:00", "Z"),
        "expires_at": (expires_at or issued_at + timedelta(seconds=60))
        .isoformat()
        .replace("+00:00", "Z"),
        "scope_revisions": [{"scope_type": "SYSTEM", "scope_id": "SYSTEM", "trust_seq": 2}],
        "policy_digests": [
            {
                "policy_id": "policy-system",
                "policy_version": 1,
                "policy_digest": "sha256:" + "b" * 64,
            }
        ],
        "anchor_states": [
            {
                "anchor_id": "root",
                "public_key_fingerprint": "sha256:" + "1" * 64,
                "state": "ACTIVE",
            }
        ],
        "revocation_watermark": [{"scope_type": "SYSTEM", "scope_id": "SYSTEM", "trust_seq": 2}],
        "revocation_index_ref": built.ref,
        "revocation_index_digest": built.digest,
        "registry_signature": "header.payload.signature",
    }


def test_revocation_index_is_content_addressed_and_order_independent() -> None:
    first = _revocation(sequence=2)
    second = _revocation(
        subject_type="SIGNING_KEY",
        subject_id="key-a",
        plugin_id=None,
        artifact_digest=None,
        anchor_fingerprint="sha256:" + "c" * 64,
        sequence=3,
    )
    forward = RevocationIndex.build([first, second], 3)
    reverse = RevocationIndex.build([second, first], 3)

    assert forward == reverse
    assert forward.ref == "plugin-trust:revocation-index:3"
    assert forward.digest.startswith("sha256:")
    forward.verify([first, second])


def test_signed_view_requires_fresh_revision_valid_signature_and_matching_index() -> None:
    index = RevocationIndex.build([_revocation()], 2)
    view = _view(index=index)
    guard = TrustViewGuard(FakeVerifier())

    accepted = guard.accept(view, index, local_revision=1, now=NOW)
    assert accepted.view_revision == VIEW_REVISION_TWO
    assert accepted.revocations == (_revocation(),)
    refreshed = {
        **view,
        "issued_at": (NOW + timedelta(seconds=1)).isoformat().replace("+00:00", "Z"),
        "expires_at": (NOW + timedelta(seconds=61)).isoformat().replace("+00:00", "Z"),
    }
    assert (
        guard.accept(
            refreshed, index, local_revision=0, now=NOW + timedelta(seconds=1)
        ).view_revision
        == VIEW_REVISION_TWO
    )

    with pytest.raises(TrustUnavailable, match="view_revision"):
        guard.accept(view, index, local_revision=3, now=NOW)

    with pytest.raises(TrustUnavailable, match="expired"):
        TrustViewGuard(FakeVerifier()).accept(
            _view(index=index, expires_at=NOW - timedelta(seconds=1)),
            index,
            local_revision=0,
            now=NOW,
        )

    with pytest.raises(TrustUnavailable, match="stale"):
        TrustViewGuard(FakeVerifier()).accept(
            _view(index=index, issued_at=NOW - timedelta(seconds=61)),
            index,
            local_revision=0,
            now=NOW,
        )

    with pytest.raises(TrustUnavailable, match="digest"):
        TrustViewGuard(FakeVerifier()).accept(
            {**view, "revocation_index_digest": "sha256:" + "d" * 64},
            index,
            local_revision=0,
            now=NOW,
        )

    invalid = TrustViewGuard(FakeVerifier(valid=False))
    with pytest.raises(TrustUnavailable, match="signature"):
        invalid.accept(view, index, local_revision=0, now=NOW)


def test_signed_view_rejects_duplicate_visible_anchor_ids() -> None:
    index = RevocationIndex.build([_revocation()], 2)
    view = _view(index=index)
    ambiguous = {
        **view,
        "anchor_states": [
            *view["anchor_states"],
            {
                "anchor_id": "root",
                "public_key_fingerprint": "sha256:" + "2" * 64,
                "state": "EXPIRED",
            },
        ],
    }

    with pytest.raises(TrustUnavailable, match="anchor"):
        TrustViewGuard(FakeVerifier()).accept(ambiguous, index, local_revision=0, now=NOW)


def test_local_view_store_never_rolls_back_after_observing_a_revision() -> None:
    guard = TrustViewGuard(FakeVerifier())
    first_index = RevocationIndex.build([_revocation()], 2)
    first = guard.accept(_view(index=first_index), first_index, 0, NOW)

    second_revocation = _revocation(
        subject_id="plugin-b",
        plugin_id="plugin-b",
        sequence=3,
    )
    second_index = RevocationIndex.build(
        [_revocation(), second_revocation],
        3,
    )
    second_view = _view(
        revision=3,
        issued_at=NOW + timedelta(seconds=10),
        index=second_index,
    )
    second = guard.accept(
        second_view,
        second_index,
        1,
        NOW + timedelta(seconds=10),
    )
    assert (first.view_revision, second.view_revision) == (2, 3)

    with pytest.raises(TrustUnavailable, match="view_revision"):
        guard.accept(
            _view(revision=2, issued_at=NOW + timedelta(seconds=11)),
            RevocationIndex.build([_revocation()], 2),
            0,
            NOW + timedelta(seconds=11),
        )


def _cache_key(caller: str = "caller-a") -> DecisionCacheKey:
    return DecisionCacheKey(
        tenant_id="tenant-a",
        caller_id=caller,
        plugin_id="plugin-a",
        artifact_digest="sha256:" + "a" * 64,
        signer_anchor_ids=("key-a",),
        signature_evidence=(("key-a", "EdDSA"),),
        trust_level="REVIEWED_TRUSTED",
        runtime="L2_APKG",
        policy_digests=("sha256:" + "b" * 64,),
    )


def test_positive_cache_is_bound_to_revision_watermark_and_full_scope() -> None:
    cache = TrustDecisionCache()
    key = _cache_key()
    decision = TrustDecision.trusted(("key-a",))
    cache.put(
        key,
        decision,
        view_fence=(2, "sha256:" + "d" * 64),
        revocation_watermark=(("SYSTEM", "SYSTEM", 2),),
        valid_until=NOW + timedelta(seconds=60),
    )

    assert (
        cache.get(
            key,
            view_fence=(2, "sha256:" + "d" * 64),
            revocation_watermark=(("SYSTEM", "SYSTEM", 2),),
            now=NOW,
        )
        == decision
    )
    assert (
        cache.get(
            key,
            view_fence=(3, "sha256:" + "d" * 64),
            revocation_watermark=(("SYSTEM", "SYSTEM", 2),),
            now=NOW,
        )
        is None
    )
    assert (
        cache.get(
            key,
            view_fence=(2, "sha256:" + "d" * 64),
            revocation_watermark=(("SYSTEM", "SYSTEM", 3),),
            now=NOW,
        )
        is None
    )
    assert (
        cache.get(
            _cache_key("caller-b"),
            view_fence=(2, "sha256:" + "d" * 64),
            revocation_watermark=(("SYSTEM", "SYSTEM", 2),),
            now=NOW,
        )
        is None
    )
    assert (
        cache.get(
            key,
            view_fence=(2, "sha256:" + "e" * 64),
            revocation_watermark=(("SYSTEM", "SYSTEM", 2),),
            now=NOW,
        )
        is None
    )

    cache.invalidate_scope(TrustScope("SYSTEM", "SYSTEM"))
    assert (
        cache.get(
            key,
            view_fence=(2, "sha256:" + "d" * 64),
            revocation_watermark=(("SYSTEM", "SYSTEM", 2),),
            now=NOW,
        )
        is None
    )


def _event(sequence: int = 1, *, revision: int = 2, subject: str = "plugin-a") -> dict[str, Any]:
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


def test_consumer_deduplicates_and_rejects_sequence_identity_conflicts() -> None:
    consumer = TrustEventConsumer()
    consumer.observe_view(2)

    assert consumer.apply(_event(), owner_tenant_id="SYSTEM").status is EventStatus.APPLIED
    assert consumer.apply(_event(), owner_tenant_id="SYSTEM").status is EventStatus.DUPLICATE

    conflict = _event(subject="plugin-b")
    assert (
        consumer.apply(conflict, owner_tenant_id="SYSTEM").status is EventStatus.INTEGRITY_CONFLICT
    )
    assert consumer.last_applied == 1


def test_consumer_separates_same_caller_id_in_two_tenants() -> None:
    consumer = TrustEventConsumer()
    event = _event()
    event["scope_type"] = "CALLER"
    event["scope_id"] = "shared-caller"

    tenant_a = consumer.apply(event, owner_tenant_id="tenant-a")
    tenant_b = consumer.apply({**event, "event_id": "event-tenant-b"}, owner_tenant_id="tenant-b")

    assert tenant_a.status is EventStatus.APPLIED
    assert tenant_b.status is EventStatus.APPLIED


def test_consumer_rejects_missing_owner_tenant_context() -> None:
    result = TrustEventConsumer().apply(_event(), owner_tenant_id="")
    assert result.status is EventStatus.INVALID


def test_consumer_rejects_noncanonical_scope_identity_without_advancing_state() -> None:
    consumer = TrustEventConsumer()
    consumer.observe_view(4)
    invalid_events = (
        {**_event(revision=5), "scope_id": "tenant-a"},
        {**_event(revision=5), "scope_id": "SYSTEM"},
        {**_event(revision=5), "scope_type": "TENANT", "scope_id": "tenant-a"},
    )

    for index, event in enumerate(invalid_events):
        event["event_id"] = f"invalid-scope-{index}"
        assert consumer.apply(event, owner_tenant_id="tenant-b").status is EventStatus.INVALID

    assert consumer.trust_view_revision == VIEW_REVISION_FOUR
    assert consumer.last_applied == 0
    assert consumer.pending_gap is None


def test_gap_blocks_one_scope_and_replay_applies_contiguous_pages_once() -> None:
    consumer = TrustEventConsumer()
    consumer.observe_view(3)

    gap = consumer.apply(_event(3, revision=3), owner_tenant_id="SYSTEM")
    assert gap.status is EventStatus.GAP
    assert gap.expected == 1
    assert consumer.pending_gap == VIEW_REVISION_THREE
    assert consumer.last_applied == 0

    assert consumer.apply(_event(1), owner_tenant_id="SYSTEM").status is EventStatus.APPLIED
    assert consumer.apply(_event(2), owner_tenant_id="SYSTEM").status is EventStatus.APPLIED
    assert (
        consumer.apply(_event(3, revision=3), owner_tenant_id="SYSTEM").status
        is EventStatus.APPLIED
    )
    assert consumer.pending_gap is None
    assert consumer.last_applied == VIEW_REVISION_THREE


def test_stale_event_and_view_cannot_clear_local_revocation_evidence() -> None:
    consumer = TrustEventConsumer()
    consumer.observe_view(4)
    consumer.apply(_event(1, revision=4), owner_tenant_id="SYSTEM")

    stale = consumer.apply(_event(1, revision=3), owner_tenant_id="SYSTEM")
    assert stale.status is EventStatus.INTEGRITY_CONFLICT
    assert consumer.last_applied == 1
    assert consumer.trust_view_revision == VIEW_REVISION_FOUR

    with pytest.raises(TrustUnavailable, match="view_revision"):
        consumer.observe_view(3)
    assert consumer.trust_view_revision == VIEW_REVISION_FOUR


def test_event_validation_never_reflects_untrusted_values() -> None:
    consumer = TrustEventConsumer()
    invalid = deepcopy(_event())
    invalid["trust_seq"] = 0

    result = consumer.apply(invalid, owner_tenant_id="SYSTEM")
    assert result.status is EventStatus.INVALID
    assert "0" not in result.reason
