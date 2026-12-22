import gc
import weakref
from datetime import UTC, datetime
from typing import Any, cast

import pytest
from _evidence_support import (
    RecordingReader,
    make_publish,
    make_records,
    make_target,
)
from pytest_bdd import given, scenarios, then, when

from ars.domains.skill import release_evidence as evidence
from ars.domains.skill import release_models as release
from ars.domains.skill import release_proof as proof

scenarios("../../../features/skill/release_models.feature")

_SECRET = b"k" * 32
_NOW = datetime(2026, 12, 22, 8, 0, tzinfo=UTC)
_ERROR = "release state transition failed"
_Target = evidence.EvidenceVerificationTarget
_Identity = release.ReleaseIdentity
_STAGES = (
    release.DraftRelease,
    release.ResolvingRelease,
    release.ScanningRelease,
    release.VerifiedRelease,
    release.PublishedRelease,
    release.DeprecatedRelease,
)


def _trusted(secret: bytes, reader: RecordingReader) -> proof.VerificationAuthority:
    return proof._create_verification_authority(secret, reader)


def _request(target: _Target, references: evidence.PublishEvidence) -> proof.VerificationRequest:
    return proof.VerificationRequest(target=target, references=references, issued_at=_NOW)


def _identity(target: _Target) -> _Identity:
    return _Identity(
        target.scope,
        target.skill_id,
        target.version_id,
        target.content_digest,
        target.lock_reference,
    )


def _case() -> tuple[Any, ...]:
    target = make_target()
    references = make_publish()
    reader = RecordingReader(make_records(target, references))
    authority = _trusted(_SECRET, reader)
    lifecycle = release.ReleaseLifecycle(authority)
    durable = authority.issue(_request(target, references))
    return target, references, reader, authority, lifecycle, durable


def _scanning(lifecycle: release.ReleaseLifecycle, identity: _Identity) -> Any:
    return lifecycle.start(identity).begin_resolving().begin_scanning()


@given("a trusted release lifecycle and proof", target_fixture="context")
def lifecycle_context() -> dict[str, Any]:
    target, references, reader, authority, lifecycle, durable = _case()
    identity = _identity(target)
    return {
        "target": target,
        "references": references,
        "reader": reader,
        "authority": authority,
        "lifecycle": lifecycle,
        "proof": durable,
        "identity": identity,
        "draft": lifecycle.start(identity),
    }


@when("the release advances through verified and published")
def advance_release(context: dict[str, Any]) -> None:
    resolving = context["draft"].begin_resolving()
    scanning = resolving.begin_scanning()
    verified = scanning.verify(proof=context["proof"])
    exposed = verified.snapshot
    object.__setattr__(exposed, "proof_id", "proof-" + "0" * 32)
    context.update(
        resolving=resolving,
        scanning=scanning,
        verified=verified,
        exposed=exposed,
        published=verified.publish(),
    )


@then("states advance only in order and atomic proof snapshots are retained")
def ordered_states(context: dict[str, Any]) -> None:
    names = ("draft", "resolving", "scanning", "verified", "published")
    assert [context[name].status for name in names] == list(release.ReleaseState)[:5]
    snapshot = context["published"].snapshot
    assert type(snapshot) is proof.VerifiedSnapshot
    assert snapshot.proof_id == context["proof"].proof_id
    assert snapshot.evidence == context["references"]
    assert snapshot.proof is not snapshot.proof
    assert snapshot is not context["exposed"]
    assert snapshot.proof_id != context["exposed"].proof_id
    assert context["published"].snapshot is not snapshot
    assert context["published"].evidence == context["references"]
    assert context["published"].proof_id == context["proof"].proof_id
    assert context["published"].target == context["target"]
    assert context["verified"].evidence == context["references"]
    assert context["verified"].proof_id == context["proof"].proof_id
    with pytest.raises(release.ReleaseStateError, match=_ERROR):
        context["verified"].publish()


@when("public construction and caller authority replacement are attempted")
def forge_release_states(context: dict[str, Any]) -> None:
    for cls in _STAGES:
        with pytest.raises(TypeError):
            cls()
        with pytest.raises(release.ReleaseStateError, match=_ERROR):
            _ = object.__new__(cls).status

    class FakePublished(release.PublishedRelease):
        __slots__ = ()

    with pytest.raises(release.ReleaseStateError, match=_ERROR):
        object.__new__(FakePublished).deprecate()

    forged_lifecycle = object.__new__(release.ReleaseLifecycle)
    with pytest.raises(release.ReleaseStateError, match=_ERROR):
        forged_lifecycle.start(context["identity"])
    with pytest.raises(TypeError):
        release.ReleaseLifecycle(cast(Any, object()))

    scanning = context["draft"].begin_resolving().begin_scanning()
    verified = scanning.verify(proof=context["proof"])
    capability = context["authority"].verify(context["proof"], target=context["target"])
    with pytest.raises(TypeError):
        scanning.verify(proof=context["proof"], capability=capability)
    with pytest.raises(TypeError):
        verified.publish(authority=context["authority"])
    for action in (
        lambda: setattr(verified, "status", release.ReleaseState.DRAFT),
        lambda: delattr(verified, "status"),
        lambda: setattr(context["lifecycle"], "authority", context["authority"]),
        lambda: delattr(context["lifecycle"], "authority"),
    ):
        with pytest.raises(AttributeError):
            action()
    assert verified.__eq__(verified) and verified != object()
    assert hash(verified) == object.__hash__(verified)
    context["verified"] = verified


@then("no forged value or replacement authority produces a trusted state")
def forged_state_rejected(context: dict[str, Any]) -> None:
    assert context["draft"].status is release.ReleaseState.DRAFT
    assert context["verified"].status is release.ReleaseState.VERIFIED


@when("proofs from another binding or unregistered authority are verified")
def cross_bound_and_unregistered(context: dict[str, Any]) -> None:
    target = context["target"]
    identity = context["identity"]
    references = context["references"]
    other = make_target(lock_reference="lock:8")
    other_reader = RecordingReader(make_records(other, references))
    other_proof = _trusted(_SECRET, other_reader).issue(_request(other, references))
    wrong_proof = _trusted(b"z" * 32, context["reader"]).issue(_request(target, references))
    forged_lifecycle = release.ReleaseLifecycle(object.__new__(proof.VerificationAuthority))
    candidates = (
        (_scanning(context["lifecycle"], identity), other_proof),
        (_scanning(context["lifecycle"], identity), wrong_proof),
        (_scanning(forged_lifecycle, identity), context["proof"]),
    )
    for scanning, candidate in candidates:
        with pytest.raises(evidence.EvidenceVerificationError):
            scanning.verify(proof=candidate)
        assert scanning.status is release.ReleaseState.SCANNING
    context["other_target"] = other


@then("verification fails without creating verified state")
def cross_bound_rejected(context: dict[str, Any]) -> None:
    assert context["draft"].status is release.ReleaseState.DRAFT
    assert context["other_target"].lock_reference == "lock:8"


@when("rollback is scanned with the old proof after the reader is emptied")
def rollback_old_proof(context: dict[str, Any]) -> None:
    target = context["target"]
    references = context["references"]
    reader = context["reader"]
    authority = context["authority"]
    durable = context["proof"]
    scanning = _scanning(context["lifecycle"], context["identity"])
    published = scanning.verify(proof=durable).publish()
    with pytest.raises(release.ReleaseStateError, match=_ERROR):
        context["lifecycle"].__init__(authority)
    rollback = published.rollback()
    old_snapshot = authority.verify(durable, target=target).consume(proof=durable, target=target)
    reader.records.clear()
    request = _request(target, references)
    with pytest.raises(evidence.EvidenceVerificationError):
        authority.issue(request)
    re_scanning = rollback.begin_resolving().begin_scanning()
    with pytest.raises(release.ReleaseStateError, match=_ERROR):
        re_scanning.verify(proof=durable)
    assert re_scanning.status is release.ReleaseState.SCANNING
    reader.records.update(make_records(target, references))
    fresh = authority.issue(request)
    context.update(
        published=published,
        rollback=rollback,
        re_scanning=re_scanning,
        old_snapshot=old_snapshot,
        fresh=fresh,
        fresh_verified=re_scanning.verify(proof=fresh),
    )


@then("the old proof id is rejected and only a fresh issued proof advances")
def rollback_retires_old_proof(context: dict[str, Any]) -> None:
    assert context["old_snapshot"].proof_id == context["proof"].proof_id
    assert context["fresh"].proof_id != context["proof"].proof_id
    assert context["published"].status is release.ReleaseState.PUBLISHED
    assert context["re_scanning"].status is release.ReleaseState.SCANNING
    assert context["fresh_verified"].status is release.ReleaseState.VERIFIED
    assert context["fresh_verified"].proof_id == context["fresh"].proof_id


@when("a second lifecycle for the same authority scans the retired proof")
def second_lifecycle_replay(context: dict[str, Any]) -> None:
    target = context["target"]
    authority = context["authority"]
    durable = context["proof"]
    first_published = (
        _scanning(context["lifecycle"], context["identity"]).verify(proof=durable).publish()
    )
    second = release.ReleaseLifecycle(authority)
    scanning = _scanning(second, context["identity"])
    with pytest.raises(release.ReleaseStateError, match=_ERROR):
        scanning.verify(proof=durable)
    fresh = authority.issue(_request(target, context["references"]))
    second_verified = scanning.verify(proof=fresh)
    context.update(
        first_published=first_published,
        second=second,
        second_scanning=scanning,
        second_verified=second_verified,
        second_published=second_verified.publish(),
        second_fresh=fresh,
    )


@then("only a fresh issued proof advances the second lifecycle")
def second_lifecycle_retires_old_proof(context: dict[str, Any]) -> None:
    assert context["first_published"].status is release.ReleaseState.PUBLISHED
    assert context["first_published"].proof_id == context["proof"].proof_id
    assert context["second"] is not context["lifecycle"]
    assert context["second_scanning"].status is release.ReleaseState.SCANNING
    assert context["second_verified"].status is release.ReleaseState.VERIFIED
    assert context["second_verified"].proof_id == context["second_fresh"].proof_id
    assert context["second_fresh"].proof_id != context["proof"].proof_id
    assert context["second_published"].status is release.ReleaseState.PUBLISHED
    assert context["second_published"].proof_id == context["second_fresh"].proof_id


@when("another branch rolls back after an earlier branch was verified")
def stale_verified_after_rollback(context: dict[str, Any]) -> None:
    authority = context["authority"]
    stale = _scanning(context["lifecycle"], context["identity"]).verify(proof=context["proof"])
    request = _request(context["target"], context["references"])
    published = (
        _scanning(context["lifecycle"], context["identity"])
        .verify(proof=authority.issue(request))
        .publish()
    )
    rollback = published.rollback()
    with pytest.raises(release.ReleaseStateError, match=_ERROR):
        stale.publish()
    re_scanning = rollback.begin_resolving().begin_scanning()
    fresh = authority.issue(request)
    context.update(
        stale=stale,
        published=published,
        rollback=rollback,
        fresh=fresh,
        fresh_verified=re_scanning.verify(proof=fresh),
    )


@then("the stale verified branch is rejected and a post-rollback fresh proof advances")
def stale_verified_rejected(context: dict[str, Any]) -> None:
    assert context["stale"].status is release.ReleaseState.VERIFIED
    assert context["published"].status is release.ReleaseState.PUBLISHED
    assert context["rollback"].status is release.ReleaseState.DRAFT
    assert context["fresh"].proof_id != context["proof"].proof_id
    assert context["fresh_verified"].status is release.ReleaseState.VERIFIED
    assert context["fresh_verified"].publish().proof_id == context["fresh"].proof_id


@when("the published release is deprecated and rolled back")
def deprecate_and_rollback(context: dict[str, Any]) -> None:
    scanning = _scanning(context["lifecycle"], context["identity"])
    published = scanning.verify(proof=context["proof"]).publish()
    deprecated = published.deprecate()
    rollback = deprecated.rollback()
    re_scanning = rollback.begin_resolving().begin_scanning()
    with pytest.raises(release.ReleaseStateError, match=_ERROR):
        re_scanning.verify(proof=context["proof"])
    context.update(
        published=published,
        deprecated=deprecated,
        rollback=rollback,
        re_scanning=re_scanning,
    )


@then("the deprecated fact retains its snapshot and rollback is a new draft")
def deprecation_retained(context: dict[str, Any]) -> None:
    deprecated = context["deprecated"]
    published = context["published"]
    rollback = context["rollback"]
    assert deprecated.status is release.ReleaseState.DEPRECATED
    assert published.status is release.ReleaseState.PUBLISHED
    assert deprecated.snapshot.proof_id == published.snapshot.proof_id
    assert deprecated.proof_id == context["proof"].proof_id
    assert deprecated.evidence == context["references"]
    assert rollback is not context["draft"]
    assert rollback.status is release.ReleaseState.DRAFT
    assert rollback.identity.target == context["target"]
    assert context["re_scanning"].status is release.ReleaseState.SCANNING


def test_identity_validation_and_forged_state_boundaries() -> None:
    assert [state.value for state in release.ReleaseState] == [
        "draft",
        "resolving",
        "scanning",
        "verified",
        "published",
        "deprecated",
    ]
    target = make_target()
    identity = _identity(target)
    assert identity.target == target
    for scope, skill in ((object(), "skill-a"), (target.scope, 1)):
        with pytest.raises(TypeError):
            release.ReleaseIdentity(
                cast(Any, scope), cast(Any, skill), "v", target.content_digest, "lock:7"
            )
    for values in (
        (target.scope, "bad id", "v", target.content_digest, "lock:7"),
        (target.scope, "skill-a", "bad id", target.content_digest, "lock:7"),
        (target.scope, "skill-a", "v", "sha256:bad", "lock:7"),
        (target.scope, "skill-a", "v", target.content_digest, ""),
    ):
        with pytest.raises(ValueError):
            release.ReleaseIdentity(*values)
    with pytest.raises(release.ReleaseStateError, match=_ERROR):
        release.ReleaseLifecycle.start(cast(Any, object()), identity)

    _, _, _, authority, lifecycle, durable = _case()
    with pytest.raises(TypeError):
        release.ReleaseLifecycle(cast(Any, object()))
    with pytest.raises(release.ReleaseStateError, match=_ERROR):
        lifecycle.__init__(authority)
    with pytest.raises(release.ReleaseStateError, match=_ERROR):
        release.ReleaseLifecycle.start(cast(Any, object()), identity)
    with pytest.raises(TypeError):
        lifecycle.start(cast(Any, object()))
    with pytest.raises(TypeError):
        _scanning(lifecycle, identity).verify(proof=cast(Any, object()))
    with pytest.raises(release.ReleaseStateError, match=_ERROR):
        release.ResolvingRelease.begin_scanning(_scanning(lifecycle, identity))

    verified = _scanning(lifecycle, identity).verify(proof=durable)
    object.__setattr__(verified, "__class__", release.PublishedRelease)
    with pytest.raises(release.ReleaseStateError, match=_ERROR):
        _ = verified.status


def test_same_secret_authorities_share_retired_proofs() -> None:
    target, references, reader, authority, lifecycle, durable = _case()
    identity = _identity(target)
    peer_scan = _scanning(release.ReleaseLifecycle(_trusted(_SECRET, reader)), identity)
    stale = peer_scan.verify(proof=durable)
    other = authority.issue(_request(target, references))
    _scanning(lifecycle, identity).verify(proof=other).publish().rollback()
    with pytest.raises(release.ReleaseStateError, match=_ERROR):
        stale.publish()
    with pytest.raises(release.ReleaseStateError, match=_ERROR):
        peer_scan.verify(proof=durable)
    fresh = _trusted(_SECRET, reader).issue(_request(target, references))
    assert peer_scan.verify(proof=fresh).publish().proof_id == fresh.proof_id
    foreign = _trusted(b"z" * 32, reader)
    foreign_scan = _scanning(release.ReleaseLifecycle(foreign), identity)
    with pytest.raises(evidence.EvidenceVerificationError):
        foreign_scan.verify(proof=durable)
    foreign_fresh = foreign.issue(_request(target, references))
    assert foreign_scan.verify(proof=foreign_fresh).proof_id == foreign_fresh.proof_id


def test_signing_domain_survives_authority_gc() -> None:
    target, references, reader, authority, lifecycle, durable = _case()
    identity = _identity(target)
    ref = weakref.ref(authority)
    _scanning(lifecycle, identity).verify(proof=durable).publish().rollback()
    del authority, lifecycle
    gc.collect()
    assert ref() is None
    scanning = _scanning(release.ReleaseLifecycle(_trusted(_SECRET, reader)), identity)
    with pytest.raises(release.ReleaseStateError, match=_ERROR):
        scanning.verify(proof=durable)
    fresh = _trusted(_SECRET, reader).issue(_request(target, references))
    assert scanning.verify(proof=fresh).publish().proof_id == fresh.proof_id
