from __future__ import annotations

import json
from datetime import timedelta
from typing import Any, cast

import pytest
from contract.plugin_trust.test_trust_evaluation import (
    AT,
    _anchor,
    _anchors,
    _artifact,
    _policy,
    _revocation,
)
from sqlalchemy.ext.asyncio import AsyncSession

from ars.plugin_runtime.trust import (
    ArtifactSignature,
    DecisionCode,
    EvaluationContext,
    RevocationIndex,
    SignatureVerifier,
    TrustDecision,
    TrustDecisionCache,
    TrustDecisionService,
    TrustLevel,
    TrustUnavailable,
)
from ars.plugin_runtime.trust import decision as decision_module
from ars.plugin_runtime.trust._view_builder import ViewBuilder, ViewSnapshot
from ars.plugin_runtime.trust.contracts import digest_value
from ars.plugin_runtime.trust.models import AcceptedTrustView, DecisionCacheKey


class Verifier(SignatureVerifier):
    def __init__(self) -> None:
        self.view_calls = 0

    def verify_registry_view(self, payload: dict[str, Any], signature: str) -> bool:
        self.view_calls += 1
        return signature == "header.payload.signature"

    def verify_policy(self, policy: dict[str, Any], signer_anchor_id: str, signature: str) -> bool:
        return True


class Result:
    def __init__(self, row: tuple[Any, ...] | None) -> None:
        self.row = row

    def one_or_none(self) -> tuple[Any, ...] | None:
        return self.row


class OneRowSession:
    def __init__(self, row: tuple[Any, ...] | None) -> None:
        self.row = row

    async def execute(self, statement, parameters):
        del statement, parameters
        return Result(self.row)


class SequencedSession:
    def __init__(self, rows: list[tuple[Any, ...] | None]) -> None:
        self.rows = rows

    async def execute(self, statement, parameters):
        del statement, parameters
        return Result(self.rows.pop(0))


def _index_and_view():
    revocation = _revocation(
        "ARTIFACT",
        "plugin-a",
        plugin_id="plugin-a",
        artifact_digest="sha256:" + "a" * 64,
    )
    index = RevocationIndex.build([revocation], 2)
    view = {
        "view_schema_version": 1,
        "view_revision": 2,
        "issued_at": "2026-11-30T00:00:00Z",
        "expires_at": "2026-11-30T00:01:00Z",
        "scope_revisions": [{"scope_type": "SYSTEM", "scope_id": "SYSTEM", "trust_seq": 2}],
        "policy_digests": [
            {
                "policy_id": "policy-system",
                "policy_version": 1,
                "policy_digest": "sha256:" + "a" * 64,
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
        "revocation_index_ref": index.ref,
        "revocation_index_digest": index.digest,
        "registry_signature": "header.payload.signature",
    }
    return index, view


def _context() -> EvaluationContext:
    return EvaluationContext("tenant-a", "caller-a", TrustLevel.REVIEWED_TRUSTED, AT)


def _metadata_row(
    global_revision: int,
    view: dict[str, Any],
    index: RevocationIndex,
    *,
    heads: list[dict[str, Any]] | None = None,
) -> tuple[Any, ...]:
    return (
        global_revision,
        json.dumps(view),
        digest_value(view),
        json.dumps(index.payload),
        index.ref,
        index.digest,
        json.dumps(heads if heads is not None else view["scope_revisions"]),
    )


@pytest.mark.asyncio
async def test_decision_reader_rejects_missing_stale_and_hash_mismatched_views() -> None:
    context = _context()
    service = TrustDecisionService(cast(AsyncSession, OneRowSession(None)), Verifier())
    with pytest.raises(TrustUnavailable, match="signed view"):
        await service.evaluate(
            artifact=_artifact(),
            signatures=[ArtifactSignature("key-a", "EdDSA")],
            context=context,
        )

    index, view = _index_and_view()
    stale_view = {
        **view,
        "scope_revisions": [{"scope_type": "SYSTEM", "scope_id": "SYSTEM", "trust_seq": 1}],
    }
    stale = TrustDecisionService(
        cast(
            AsyncSession,
            OneRowSession(_metadata_row(2, stale_view, index)),
        ),
        Verifier(),
    )
    with pytest.raises(TrustUnavailable, match="stale or corrupt"):
        await stale.evaluate(
            artifact=_artifact(),
            signatures=[ArtifactSignature("key-a", "EdDSA")],
            context=context,
        )

    corrupted_row = list(_metadata_row(2, view, index))
    corrupted_row[2] = "sha256:" + "0" * 64
    corrupted = TrustDecisionService(
        cast(AsyncSession, OneRowSession(tuple(corrupted_row))),
        Verifier(),
    )
    with pytest.raises(TrustUnavailable, match="stale or corrupt"):
        await corrupted.evaluate(
            artifact=_artifact(),
            signatures=[ArtifactSignature("key-a", "EdDSA")],
            context=context,
        )

    for payload in ("not-json", "[]", "{}", json.dumps({"view_revision": True})):
        malformed = TrustDecisionService(
            cast(
                AsyncSession,
                OneRowSession((2, payload, "sha256:" + "0" * 64)),
            ),
            Verifier(),
        )
        with pytest.raises(TrustUnavailable, match="signed view contract"):
            await malformed.evaluate(
                artifact=_artifact(),
                signatures=[ArtifactSignature("key-a", "EdDSA")],
                context=context,
            )

    missing_scope_fence = {"view_revision": 2}
    malformed = TrustDecisionService(
        cast(
            AsyncSession,
            OneRowSession(_metadata_row(2, missing_scope_fence, index, heads=[])),
        ),
        Verifier(),
    )
    with pytest.raises(TrustUnavailable, match="stale or corrupt"):
        await malformed.evaluate(
            artifact=_artifact(),
            signatures=[ArtifactSignature("key-a", "EdDSA")],
            context=context,
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "artifact",
    [
        {},
        {**_artifact(), "signer_key_ids": "key-a"},
        {**_artifact(), "signer_key_ids": [1]},
    ],
)
async def test_decision_reader_rejects_malformed_envelope_before_cache_key(
    artifact: dict[str, Any],
) -> None:
    _, view = _index_and_view()
    metadata = (2, json.dumps(view), digest_value(view))
    service = TrustDecisionService(cast(AsyncSession, OneRowSession(metadata)), Verifier())

    decision = await service.evaluate(
        artifact=artifact,
        signatures=[ArtifactSignature("key-a", "EdDSA")],
        context=_context(),
    )

    assert decision == TrustDecision.denied(DecisionCode.ENVELOPE_INVALID, "contract rejected")


@pytest.mark.asyncio
async def test_decision_reader_rejects_malformed_signature_evidence() -> None:
    service = TrustDecisionService(cast(AsyncSession, OneRowSession(None)), Verifier())

    decision = await service.evaluate(
        artifact=_artifact(),
        signatures=cast(Any, [object()]),
        context=_context(),
    )

    assert decision == TrustDecision.denied(DecisionCode.ENVELOPE_INVALID, "contract rejected")


@pytest.mark.asyncio
async def test_decision_reader_rejects_non_sequence_signature_evidence() -> None:
    service = TrustDecisionService(cast(AsyncSession, OneRowSession(None)), Verifier())

    decision = await service.evaluate(
        artifact=_artifact(),
        signatures=cast(Any, None),
        context=_context(),
    )

    assert decision == TrustDecision.denied(DecisionCode.ENVELOPE_INVALID, "contract rejected")


def _full_row(index: RevocationIndex, view: dict[str, Any]):
    return (
        2,
        2,
        json.dumps(view),
        digest_value(view),
        json.dumps(index.payload),
        [],
        [],
        "[]",
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("corruption", ["signature", "index_ref", "stored_index_ref"])
async def test_corrupted_same_revision_view_is_rejected_before_decision_cache(
    corruption: str,
) -> None:
    _, view = _index_and_view()
    index = RevocationIndex.build(
        [
            _revocation(
                "ARTIFACT",
                "plugin-a",
                plugin_id="plugin-a",
                artifact_digest="sha256:" + "b" * 64,
            )
        ],
        2,
    )
    view = {
        **view,
        "revocation_index_ref": index.ref,
        "revocation_index_digest": index.digest,
    }
    policies = [_policy("SYSTEM", "SYSTEM")]
    anchors = _anchors()
    view["anchor_states"] = ViewBuilder._anchor_states(anchors)
    valid_snapshot = (
        2,
        2,
        json.dumps(view),
        digest_value(view),
        json.dumps(index.payload),
        [json.dumps(item) for item in policies],
        [json.dumps(item) for item in anchors],
        json.dumps(view["scope_revisions"]),
    )
    metadata = _metadata_row(2, view, index)
    corrupt_view = dict(view)
    if corruption == "signature":
        corrupt_view["registry_signature"] = "corrupt.signature.evidence"
    elif corruption == "index_ref":
        corrupt_view["revocation_index_ref"] = "plugin-trust:revocation-index:999"
    corrupt_metadata = list(_metadata_row(2, corrupt_view, index))
    if corruption == "stored_index_ref":
        corrupt_metadata[4] = "plugin-trust:revocation-index:999"
    session = SequencedSession(
        [None, None, metadata, valid_snapshot, None, None, tuple(corrupt_metadata)]
    )
    verifier = Verifier()
    service = TrustDecisionService(cast(AsyncSession, session), verifier)

    first = await service.evaluate(
        artifact=_artifact(),
        signatures=[ArtifactSignature("key-a", "EdDSA")],
        context=_context(),
    )
    assert first.code is DecisionCode.TRUSTED
    calls_after_first = verifier.view_calls

    with pytest.raises(TrustUnavailable):
        await service.evaluate(
            artifact=_artifact(),
            signatures=[ArtifactSignature("key-a", "EdDSA")],
            context=_context(),
        )
    if corruption == "signature":
        assert verifier.view_calls > calls_after_first


def test_index_payload_contract_rejects_invalid_json_and_revocations() -> None:
    with pytest.raises(TrustUnavailable, match="contract"):
        TrustDecisionService._index_from_payload("not-json", 2)
    with pytest.raises(TrustUnavailable, match="contract"):
        TrustDecisionService._index_from_payload("[]", 2)
    with pytest.raises(TrustUnavailable, match="contract"):
        TrustDecisionService._index_from_payload(
            json.dumps({"schema_version": 1, "view_revision": 2, "revocations": [{}]}),
            2,
        )


@pytest.mark.asyncio
async def test_persistent_service_rejects_observed_revision_rollback() -> None:
    policies = [_policy("SYSTEM", "SYSTEM")]
    anchors = _anchors()
    rev2_index, rev2_view = _index_and_view()
    rev2_view["anchor_states"] = ViewBuilder._anchor_states(anchors)
    rev1_index = RevocationIndex.build([], 1)
    rev1_view = {
        **rev2_view,
        "view_revision": 1,
        "scope_revisions": [{"scope_type": "SYSTEM", "scope_id": "SYSTEM", "trust_seq": 1}],
        "revocation_watermark": [{"scope_type": "SYSTEM", "scope_id": "SYSTEM", "trust_seq": 1}],
        "revocation_index_ref": rev1_index.ref,
        "revocation_index_digest": rev1_index.digest,
    }

    def metadata(revision: int, view: dict[str, Any], index: RevocationIndex):
        return _metadata_row(revision, view, index)

    def snapshot(revision: int, view: dict[str, Any], index: RevocationIndex):
        return (
            revision,
            revision,
            json.dumps(view),
            digest_value(view),
            json.dumps(index.payload),
            [json.dumps(item) for item in policies],
            [json.dumps(item) for item in anchors],
            json.dumps(view["scope_revisions"]),
        )

    session = SequencedSession(
        [
            None,
            None,
            metadata(2, rev2_view, rev2_index),
            snapshot(2, rev2_view, rev2_index),
            None,
            None,
            metadata(1, rev1_view, rev1_index),
            snapshot(1, rev1_view, rev1_index),
        ]
    )
    service = TrustDecisionService(cast(AsyncSession, session), Verifier())
    request = {
        "artifact": _artifact(),
        "signatures": [ArtifactSignature("key-a", "EdDSA")],
        "context": _context(),
    }

    first = await service.evaluate(**request)
    assert first.code is DecisionCode.ARTIFACT_REVOKED
    with pytest.raises(TrustUnavailable, match="revision cannot roll back|view_revision"):
        await service.evaluate(**request)


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["missing", "revision", "index", "contract", "facts"])
async def test_decision_reader_snapshot_corruption_fails_closed(failure: str) -> None:
    index, view = _index_and_view()
    row = list(_full_row(index, view))
    expected_revision = 2
    expected_hash = digest_value(view)
    if failure == "missing":
        row[2] = None
    elif failure == "revision":
        expected_revision = 1
    elif failure == "index":
        payload = {**index.payload, "view_revision": 3}
        row[4] = json.dumps(payload)
    elif failure == "contract":
        payload = {**index.payload, "revocations": "invalid"}
        row[4] = json.dumps(payload)
    service = TrustDecisionService(cast(AsyncSession, OneRowSession(tuple(row))), Verifier())
    with pytest.raises(TrustUnavailable):
        await service._load_and_verify(
            _context(),
            expected_revision=expected_revision,
            expected_hash=expected_hash,
            now=AT,
        )


def test_verified_view_cache_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(decision_module, "_MAX_VERIFIED_VIEWS", 1)
    service = TrustDecisionService(cast(AsyncSession, OneRowSession(None)), Verifier())
    value = cast(
        tuple[AcceptedTrustView, ViewSnapshot],
        (object(), object()),
    )
    first = ("tenant", "caller", 1, "hash-1")
    second = ("tenant", "caller", 2, "hash-2")
    service._remember_verified(first, value)
    service._remember_verified(second, value)
    assert first not in service._verified
    assert second in service._verified


def test_decision_cache_rejects_invalid_capacity_and_evicts_oldest() -> None:
    with pytest.raises(ValueError):
        TrustDecisionCache(0)
    cache = TrustDecisionCache(max_entries=1)
    first = DecisionCacheKey(
        "t",
        "c",
        "p1",
        "sha256:" + "1" * 64,
        ("k",),
        (("k", "EdDSA"),),
        "REVIEWED_TRUSTED",
        "L2_APKG",
        ("d",),
    )
    second = DecisionCacheKey(
        "t",
        "c",
        "p2",
        "sha256:" + "2" * 64,
        ("k",),
        (("k", "EdDSA"),),
        "REVIEWED_TRUSTED",
        "L2_APKG",
        ("d",),
    )
    decision = TrustDecision.trusted(("k",))
    cache.put(
        first,
        decision,
        view_fence=(1, "sha256:" + "9" * 64),
        revocation_watermark=(),
        valid_until=AT + timedelta(minutes=1),
    )
    cache.put(
        second,
        decision,
        view_fence=(1, "sha256:" + "9" * 64),
        revocation_watermark=(),
        valid_until=AT + timedelta(minutes=1),
    )
    assert (
        cache.get(
            first,
            view_fence=(1, "sha256:" + "9" * 64),
            revocation_watermark=(),
            now=AT,
        )
        is None
    )
    assert (
        cache.get(
            second,
            view_fence=(1, "sha256:" + "9" * 64),
            revocation_watermark=(),
            now=AT,
        )
        == decision
    )


def test_decision_cache_validity_uses_policy_anchor_and_future_revocation() -> None:
    index, view = _index_and_view()
    policy = {**_policy("SYSTEM", "SYSTEM"), "valid_until": None}
    retiring = _anchor(
        "root",
        "sha256:" + "1" * 64,
        parent=None,
        state="RETIRING",
    )
    future = _revocation(
        "ARTIFACT",
        "plugin-a",
        plugin_id="plugin-a",
        artifact_digest="sha256:" + "b" * 64,
        effective_at="2026-11-30T00:00:10Z",
        trust_seq=3,
    )
    past = _revocation(
        "ARTIFACT",
        "plugin-a",
        plugin_id="plugin-a",
        artifact_digest="sha256:" + "c" * 64,
        effective_at="2026-11-29T23:59:00Z",
        trust_seq=2,
    )
    expired_policy = {
        **_policy("TENANT", "tenant-a"),
        "policy_id": "expired-policy",
        "valid_until": "2026-11-29T23:59:00Z",
    }
    expired_anchor = {
        **_anchor("expired-key", "sha256:" + "e" * 64, parent="root"),
        "state": "EXPIRED",
        "not_after": "2026-11-29T23:59:00Z",
        "retire_at": "2026-11-29T23:58:00Z",
    }
    snapshot = ViewSnapshot(
        view,
        index,
        [policy, expired_policy],
        [retiring, expired_anchor],
        [past, future],
        view["scope_revisions"],
    )
    valid_until = TrustDecisionService._decision_valid_until(snapshot, AT)
    assert valid_until.isoformat().replace("+00:00", "Z") == "2026-11-30T00:00:10Z"
