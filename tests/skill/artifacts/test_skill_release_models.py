from datetime import UTC, datetime
from typing import Any, cast

import pytest
from _evidence_support import (
    ALT_DIGEST,
    OTHER,
    RecordingReader,
    make_publish,
    make_records,
    make_reference,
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
_Publish = evidence.PublishEvidence
_Authority = proof.VerificationAuthority
_Proof = proof.VerificationProof
_Capability = proof.VerifiedEvidence
_STAGES = (
    release.ResolvingRelease,
    release.ScanningRelease,
    release.VerifiedRelease,
    release.PublishedRelease,
    release.DeprecatedRelease,
)


def _identity(target: _Target) -> release.ReleaseIdentity:
    return release.ReleaseIdentity(
        target.scope,
        target.skill_id,
        target.version_id,
        target.content_digest,
        target.lock_reference,
    )


def _issued(target: _Target | None = None) -> tuple[Any, ...]:
    selected = make_target() if target is None else target
    references = make_publish()
    authority = _Authority(_SECRET, RecordingReader(make_records(selected, references)))
    durable = authority.issue(
        proof.VerificationRequest(target=selected, references=references, issued_at=_NOW)
    )
    return authority, durable, references, selected


def _draft(target: _Target) -> release.DraftRelease:
    return release.DraftRelease(_identity(target))


def _scanning(target: _Target) -> release.ScanningRelease:
    return _draft(target).begin_resolving().begin_scanning()


def _verified(target: _Target) -> tuple[Any, ...]:
    authority, durable, references, _ = _issued(target)
    scanning = _scanning(target)
    capability = authority.verify(durable, target=target)
    verified = scanning.verify(proof=durable, capability=capability)
    return authority, durable, capability, scanning, verified, references


def _published(target: _Target) -> tuple[release.PublishedRelease, _Proof]:
    authority, durable, _, _, verified, _ = _verified(target)
    return verified.publish(authority=authority), durable


@given("a release target with a valid S11 proof", target_fixture="context")
def valid_release_context() -> dict[str, Any]:
    authority, durable, references, target = _issued()
    return {
        "authority": authority,
        "proof": durable,
        "references": references,
        "target": target,
        "draft": _draft(target),
    }


@when("the release advances through verified and published")
def advance_release(context: dict[str, Any]) -> None:
    resolving = context["draft"].begin_resolving()
    scanning = resolving.begin_scanning()
    capability = context["authority"].verify(context["proof"], target=context["target"])
    verified = scanning.verify(proof=context["proof"], capability=capability)
    context.update(
        resolving=resolving,
        scanning=scanning,
        capability=capability,
        verified=verified,
        published=verified.publish(authority=context["authority"]),
    )


@then(
    "every state is reached only in order, evidence is retained, "
    "and the capability cannot be replayed"
)
def ordered_states(context: dict[str, Any]) -> None:
    names = ("draft", "resolving", "scanning", "verified", "published")
    assert [context[name].status for name in names] == list(release.ReleaseState)[:5]
    assert context["published"].evidence.to_mapping() == context["references"].to_mapping()
    assert context["published"].proof_id == context["proof"].proof_id
    assert not hasattr(context["draft"], "begin_scanning")
    assert not hasattr(context["verified"], "deprecate")
    assert not any(
        hasattr(context["published"], name)
        for name in ("begin_resolving", "begin_scanning", "verify")
    )
    with pytest.raises(evidence.EvidenceVerificationError):
        context["scanning"].verify(proof=context["proof"], capability=context["capability"])


@when("public construction, subclasses, reflection, and forged tokens are attempted")
def forge_release_states(context: dict[str, Any]) -> None:
    for cls in _STAGES:
        with pytest.raises(TypeError):
            cls()
        with pytest.raises(release.ReleaseStateError):
            _ = object.__new__(cls).status
        with pytest.raises(TypeError):
            type(f"Fake{cls.__name__}", (cls,), {"__slots__": ()})

    with pytest.raises(TypeError):

        class InternalPublished(release.PublishedRelease, internal=True):
            __slots__ = ()

    original_name = release.PublishedRelease.__name__
    release.PublishedRelease.__name__ = "ChangedPublishedRelease"
    try:
        with pytest.raises(TypeError):

            class RenamedPublished(release.PublishedRelease):
                __slots__ = ()
    finally:
        release.PublishedRelease.__name__ = original_name

    class DerivedMeta(type(release.PublishedRelease)):
        def __new__(
            mcls,
            name: str,
            bases: tuple[type, ...],
            namespace: dict[str, object],
            **kwargs: object,
        ) -> Any:
            return type.__new__(mcls, name, bases, namespace)

    with pytest.raises(TypeError):

        class DerivedPublished(release.PublishedRelease, metaclass=DerivedMeta):
            __slots__ = ()

    class Colliding:
        def __eq__(self, other: object) -> bool:
            return True

        def __hash__(self) -> int:
            return 1

    published, _ = _published(context["target"])
    context["published"] = published
    for action in (
        lambda: setattr(published, "status", release.ReleaseState.DRAFT),
        lambda: delattr(published, "status"),
        lambda: object.__setattr__(published, "forged", True),
    ):
        with pytest.raises(AttributeError):
            action()
    returned = published.evidence
    object.__setattr__(returned, "scan_report", None)
    assert published.evidence.to_mapping() == context["references"].to_mapping()
    assert published.__eq__(published) and published != Colliding()
    assert hash(published) == object.__hash__(published)

    class ForgedEvidence(_Capability):
        __slots__ = ()

    class ForgedProof(_Proof):
        __slots__ = ()

    scanning = _scanning(context["target"])
    with pytest.raises(TypeError):
        scanning.verify(
            proof=cast(Any, object.__new__(ForgedProof)),
            capability=cast(Any, object.__new__(ForgedEvidence)),
        )


@then("no forged or mutated value produces a trusted release state")
def forged_state_rejected(context: dict[str, Any]) -> None:
    assert context["published"].status is release.ReleaseState.PUBLISHED


@when("capabilities bound to another caller, skill, version, digest, or lock are consumed")
def consume_cross_bound(context: dict[str, Any]) -> None:
    changes = {
        "scope": OTHER,
        "skill_id": "skill-b",
        "version_id": "version-b",
        "content_digest": ALT_DIGEST,
        "lock_reference": "lock:8",
    }
    for field, value in changes.items():
        other = make_target(**{field: value})
        authority, durable, _, _ = _issued(other)
        scanning = _scanning(context["target"])
        with pytest.raises(evidence.EvidenceVerificationError):
            scanning.verify(proof=durable, capability=authority.verify(durable, target=other))
        assert scanning.status is release.ReleaseState.SCANNING


@then("every cross-bound transition is rejected without creating verified state")
def cross_bound_rejected(context: dict[str, Any]) -> None:
    assert context["draft"].status is release.ReleaseState.DRAFT


@given("a verified release with consumed evidence", target_fixture="context")
def verified_release_context() -> dict[str, Any]:
    target = make_target()
    authority, durable, capability, scanning, verified, references = _verified(target)
    return {
        "authority": authority,
        "proof": durable,
        "capability": capability,
        "scanning": scanning,
        "verified": verified,
        "references": references,
        "target": target,
    }


@when("publishing is attempted with the wrong authority and then the issuing authority")
def publish_with_authorities(context: dict[str, Any]) -> None:
    wrong = _Authority(b"z" * 32, RecordingReader())
    with pytest.raises(evidence.EvidenceVerificationError):
        context["verified"].publish(authority=wrong)
    context["published"] = context["verified"].publish(authority=context["authority"])


@then("only a fresh capability from the same durable proof can publish the release")
def fresh_capability_published(context: dict[str, Any]) -> None:
    assert context["published"].status is release.ReleaseState.PUBLISHED
    assert context["published"].proof_id == context["proof"].proof_id
    assert context["published"].evidence.to_mapping() == context["references"].to_mapping()


@given("a published release with trusted evidence", target_fixture="context")
def published_release_context() -> dict[str, Any]:
    target = make_target()
    published, durable = _published(target)
    return {
        "published": published,
        "proof": durable,
        "target": target,
        "references": make_publish(),
    }


@when("it is deprecated and a rollback draft is created")
def deprecate_and_rollback(context: dict[str, Any]) -> None:
    context["deprecated"] = context["published"].deprecate()
    context["rollback"] = context["deprecated"].rollback()


@then(
    "deprecation retains evidence and rollback is a new draft requiring fresh proof and capability"
)
def deprecation_and_rollback(context: dict[str, Any]) -> None:
    deprecated = context["deprecated"]
    rollback = context["rollback"]
    assert deprecated.status is release.ReleaseState.DEPRECATED
    assert context["published"].status is release.ReleaseState.PUBLISHED
    assert deprecated.evidence.to_mapping() == context["references"].to_mapping()
    assert deprecated.proof_id == context["proof"].proof_id
    assert type(rollback) is release.DraftRelease and rollback.target == context["target"]
    assert not hasattr(deprecated, "begin_resolving") and not hasattr(deprecated, "publish")
    with pytest.raises(AttributeError):
        rollback.verify(proof=context["proof"], capability=object())


def test_identity_validation_wrong_types_and_returned_snapshots() -> None:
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
    with pytest.raises(TypeError):
        release.DraftRelease(cast(Any, object()))
    returned = identity.target
    object.__setattr__(returned, "skill_id", "changed")
    assert identity.skill_id == "skill-a"

    authority, durable, references, _ = _issued(target)
    draft = _draft(target)
    resolving = draft.begin_resolving()
    scanning = resolving.begin_scanning()
    assert draft.target == resolving.target == scanning.target == target
    with pytest.raises(TypeError):
        scanning.verify(proof=cast(Any, object()), capability=cast(Any, object()))
    capability = authority.verify(durable, target=target)
    with pytest.raises(TypeError):
        scanning.verify(proof=durable, capability=cast(Any, object()))
    verified = scanning.verify(proof=durable, capability=capability)
    assert verified.evidence.to_mapping() == references.to_mapping()
    assert verified.proof_id == durable.proof_id
    with pytest.raises(TypeError):
        verified.publish(authority=cast(Any, object()))
    published = verified.publish(authority=authority)
    deprecated = published.deprecate()
    assert published.rollback().target == deprecated.rollback().target == target


def test_forged_exact_tokens_class_swap_and_restored_proof_boundaries() -> None:
    target = make_target()
    authority, durable, capability, scanning, verified, references = _verified(target)
    actions = (
        lambda: object.__new__(release.ResolvingRelease).begin_scanning(),
        lambda: object.__new__(release.ScanningRelease).verify(
            proof=durable, capability=capability
        ),
        lambda: object.__new__(release.VerifiedRelease).publish(authority=authority),
        lambda: object.__new__(release.PublishedRelease).deprecate(),
        lambda: object.__new__(release.DeprecatedRelease).rollback(),
    )
    for action in actions:
        with pytest.raises(release.ReleaseStateError, match=_ERROR):
            action()

    with pytest.raises(release.ReleaseStateError, match=_ERROR):
        release.ResolvingRelease.begin_scanning(cast(Any, _scanning(target)))

    restored = _Proof.from_stored(
        proof_id=durable.proof_id,
        target=durable.target,
        evidence=durable.evidence,
        issued_at=durable.issued_at,
        signature=durable.signature,
    )
    with pytest.raises(evidence.EvidenceVerificationError):
        scanning.verify(proof=restored, capability=capability)
    restored_capability = authority.verify(restored, target=target)
    assert (
        scanning.verify(proof=restored, capability=restored_capability).status
        is release.ReleaseState.VERIFIED
    )

    second_references = make_publish(
        {
            evidence.EvidenceKind.SKILL_SCAN: make_reference(
                evidence.EvidenceKind.SKILL_SCAN, digest=ALT_DIGEST
            )
        }
    )
    second_authority = _Authority(_SECRET, RecordingReader(make_records(target, second_references)))
    second_proof = second_authority.issue(
        proof.VerificationRequest(target=target, references=second_references, issued_at=_NOW)
    )
    original_proof_id = durable.proof_id
    for name in ("_proof_id", "_target", "_evidence", "_issued_at", "_signature"):
        object.__setattr__(durable, name, getattr(second_proof, name))
    published = verified.publish(authority=authority)
    assert published.proof_id == original_proof_id
    assert published.evidence.to_mapping() == references.to_mapping()

    object.__setattr__(verified, "__class__", release.PublishedRelease)
    with pytest.raises(release.ReleaseStateError, match=_ERROR):
        _ = verified.status


def test_deprecation_snapshot_and_rollback_fresh_capability() -> None:
    target = make_target()
    authority, durable, old_capability, _, verified, references = _verified(target)
    published = verified.publish(authority=authority)
    deprecated = published.deprecate()
    object.__setattr__(durable, "_proof_id", "proof-" + "0" * 32)
    assert deprecated.proof_id != durable.proof_id
    assert deprecated.evidence.to_mapping() == references.to_mapping()

    rollback = published.rollback()
    assert rollback is not published and rollback.target == target
    scanning = rollback.begin_resolving().begin_scanning()
    with pytest.raises(evidence.EvidenceVerificationError):
        scanning.verify(proof=durable, capability=old_capability)
    fresh_proof = authority.issue(
        proof.VerificationRequest(target=target, references=make_publish(), issued_at=_NOW)
    )
    fresh_capability = authority.verify(fresh_proof, target=target)
    assert (
        scanning.verify(proof=fresh_proof, capability=fresh_capability).status
        is release.ReleaseState.VERIFIED
    )
    assert published.status is release.ReleaseState.PUBLISHED
