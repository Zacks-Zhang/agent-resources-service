from __future__ import annotations

import dataclasses
from dataclasses import FrozenInstanceError
from datetime import UTC, datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any, cast

import pytest
from _evidence_support import (
    ALT_DIGEST,
    DIGEST,
    OTHER,
    OWNER,
    RecordingReader,
    make_publish,
    make_records,
    make_target,
)
from pytest_bdd import given, scenarios, then, when

from ars.domains.skill import release_deletion as deletion
from ars.domains.skill import release_models as release
from ars.domains.skill import release_proof as proof
from ars.domains.skill.artifact_scope import CallerScope

scenarios("../../../features/skill/release_deletion.feature")

_NOW = datetime(2026, 12, 23, 0, 0, tzinfo=UTC)
_A = "sha256:" + "1" * 64
_B = "sha256:" + "2" * 64
_C = "sha256:" + "3" * 64
_D = "sha256:" + "4" * 64


class _Text(str):
    pass


class _ScopeSubclass(CallerScope):
    pass


class _IdentitySubclass(release.ReleaseIdentity):
    pass


def _fact(**overrides: Any) -> Any:
    values: dict[str, Any] = {
        "scope": OWNER,
        "revocation_id": "revocation-1",
        "subject_digest": DIGEST,
        "reason": "compromised",
        "evidence_ref": "audit://revocation-1",
        "recorded_at": _NOW,
        "sequence": 1,
    }
    values.update(overrides)
    return deletion.RevocationFact(**values)


def _identity() -> release.ReleaseIdentity:
    return release.ReleaseIdentity(OWNER, "skill-a", "version-a", DIGEST, "lock:7")


def _ref_digest(fact: Any) -> str:
    reference = deletion.revocation_reference((fact,))
    assert reference is not None
    return reference.index_digest


def _chain() -> dict[str, Any]:
    target = make_target()
    references = make_publish()
    reader = RecordingReader(make_records(target, references))
    authority = proof._create_verification_authority(b"k" * 32, reader)
    durable = authority.issue(
        proof.VerificationRequest(target=target, references=references, issued_at=_NOW)
    )
    draft = release.ReleaseLifecycle(authority).start(_identity())
    resolving = draft.begin_resolving()
    scanning = resolving.begin_scanning()
    verified = scanning.verify(proof=durable)
    published = verified.publish()
    return {
        "draft": draft,
        "resolving": resolving,
        "scanning": scanning,
        "verified": verified,
        "published": published,
        "deprecated": published.deprecate(),
    }


@given("caller-scoped revocation facts", target_fixture="context")
def given_facts() -> dict[str, Any]:
    return {
        "facts": (_fact(), _fact(revocation_id="revocation-2", sequence=2)),
        "scope": OWNER,
    }


@when("revocation is derived for matching and foreign callers")
def derive_revocation(context: dict[str, Any]) -> None:
    facts = context["facts"]
    context["results"] = (
        deletion.is_revoked(OWNER, DIGEST, facts),
        deletion.is_revoked(OTHER, DIGEST, facts),
        deletion.is_revoked(OWNER, ALT_DIGEST, facts),
        deletion.is_revoked(OWNER, DIGEST, ()),
    )


@then("only the exact caller and subject digest are revoked")
def exact_revocation(context: dict[str, Any]) -> None:
    assert context["results"] == (True, False, False, False)


@given("two revocation facts in arbitrary order", target_fixture="context")
def given_index_facts() -> dict[str, Any]:
    first = _fact()
    return {"facts": (first, _fact(revocation_id="revocation-2", sequence=2)), "base": first}


@when("their revocation reference is derived in both orders")
def derive_references(context: dict[str, Any]) -> None:
    facts = context["facts"]
    base = _ref_digest(context["base"])
    variants = (
        _fact(scope=CallerScope("tenant-b", "caller-a")),
        _fact(scope=CallerScope("tenant-a", "caller-b")),
        _fact(revocation_id="revocation-x"),
        _fact(subject_digest=ALT_DIGEST),
        _fact(reason="superseded"),
        _fact(evidence_ref="audit://revocation-x"),
        _fact(recorded_at=_NOW + timedelta(seconds=1)),
        _fact(sequence=2),
    )
    context["result"] = (
        deletion.revocation_reference(facts),
        deletion.revocation_reference(tuple(reversed(facts))),
        base,
        tuple(_ref_digest(item) for item in variants),
        len(facts),
    )


@then("the digest is order-independent and sensitive to every business field")
def sensitive_reference(context: dict[str, Any]) -> None:
    forward, reverse, base, variant_digests, watermark = context["result"]
    assert forward == reverse
    assert forward.index_ref == f"skill-revocation-index:{watermark}"
    assert forward.watermark == watermark
    assert forward.to_mapping() == {
        "revocation_index_ref": f"skill-revocation-index:{watermark}",
        "index_digest": forward.index_digest,
        "watermark": watermark,
    }
    assert all(digest != base for digest in variant_digests)


@given("trustworthy published and deprecated releases", target_fixture="context")
def given_releases() -> dict[str, Any]:
    chain = _chain()
    chain["before"] = {
        name: (chain[name].status, chain[name].snapshot, chain[name].evidence, chain[name].proof_id)
        for name in ("published", "deprecated")
    }
    return chain


@when("deletion is planned and cleanup is scheduled with a newly retained digest")
def plan_and_schedule(context: dict[str, Any]) -> None:
    context["plans"] = {
        name: deletion.plan_deletion(
            context[name],
            blocked_at=_NOW,
            artifact_digests=(_C, _A, _B, _A),
            retained_digests=(_A,),
        )
        for name in ("published", "deprecated")
    }
    context["scheduled"] = deletion.schedule_cleanup(
        context["plans"]["deprecated"],
        at=_NOW + timedelta(minutes=1),
        latest_retained_digests=(_B,),
    )


@then("retained artifacts stay protected and release evidence is unchanged")
def protected_and_unchanged(context: dict[str, Any]) -> None:
    for name, plan in context["plans"].items():
        stage = context[name]
        assert plan.identity == stage.identity
        assert plan.cleanup_candidate_digests == (_B, _C)
        assert plan.retained_digests == (_A,)
        assert plan.cleanup_scheduled_at is None
        after = (stage.status, stage.snapshot, stage.evidence, stage.proof_id)
        assert after == context["before"][name]
        assert not hasattr(stage, "revoked") and not hasattr(plan, "revoked")
    scheduled = context["scheduled"]
    original = context["plans"]["deprecated"]
    assert scheduled.cleanup_candidate_digests == (_C,)
    assert scheduled.retained_digests == (_A, _B)
    assert scheduled.blocked_at == original.blocked_at == _NOW
    assert original.cleanup_scheduled_at is None
    assert original.cleanup_candidate_digests == (_B, _C)
    assert original.retained_digests == (_A,)


@given("real lifecycle stages and forged release objects", target_fixture="context")
def given_fail_closed_inputs() -> dict[str, Any]:
    chain = _chain()

    class FakePublished(release.PublishedRelease):
        __slots__ = ()

    chain["invalid_releases"] = (
        chain["draft"],
        chain["resolving"],
        chain["scanning"],
        chain["verified"],
        object.__new__(FakePublished),
        SimpleNamespace(identity=_identity()),
    )
    chain["forged"] = object.__new__(release.PublishedRelease)
    return chain


@when("invalid deletion and revocation boundaries are attempted")
def attempt_invalid_boundaries(context: dict[str, Any]) -> None:
    for invalid in context["invalid_releases"]:
        with pytest.raises(TypeError):
            deletion.plan_deletion(
                invalid, blocked_at=_NOW, artifact_digests=(_A,), retained_digests=()
            )
    with pytest.raises(release.ReleaseStateError):
        deletion.plan_deletion(
            context["forged"], blocked_at=_NOW, artifact_digests=(_A,), retained_digests=()
        )
    with pytest.raises(TypeError):
        deletion.is_revoked(OWNER, DIGEST, cast(Any, [_fact()]))
    with pytest.raises(ValueError):
        deletion.revocation_reference((_fact(), _fact(sequence=2)))


@then("every invalid boundary is rejected without mutating earlier values")
def invalid_boundaries_closed(context: dict[str, Any]) -> None:
    assert context["published"].status is release.ReleaseState.PUBLISHED
    assert context["deprecated"].status is release.ReleaseState.DEPRECATED


def test_revocation_fact_boundaries_and_validation() -> None:
    fact = _fact(
        reason="r" * 1024,
        evidence_ref="e" * 2048,
        recorded_at=_NOW.astimezone(timezone(timedelta(hours=8))),
        sequence=2,
    )
    assert fact.recorded_at == _NOW and fact.recorded_at.tzinfo is UTC
    with pytest.raises(FrozenInstanceError):
        fact.sequence = 3
    with pytest.raises(AttributeError):
        _ = fact.__dict__
    bad_scope = object.__new__(CallerScope)
    object.__setattr__(bad_scope, "tenant_id", "bad tenant")
    object.__setattr__(bad_scope, "caller_id", "caller-a")
    with pytest.raises(ValueError):
        _fact(scope=bad_scope)
    invalid = (
        {"scope": object()},
        {"scope": _ScopeSubclass("tenant-a", "caller-a")},
        {"revocation_id": "bad id"},
        {"revocation_id": _Text("revocation-1")},
        {"subject_digest": "sha256:bad"},
        {"reason": "   "},
        {"reason": " compromised "},
        {"reason": "bad\x00reason"},
        {"reason": "r" * 1025},
        {"reason": "bad\ud800"},
        {"evidence_ref": ""},
        {"evidence_ref": " audit://1 "},
        {"evidence_ref": "e" * 2049},
        {"evidence_ref": _Text("audit://1")},
        {"recorded_at": datetime(2026, 12, 23)},
        {"recorded_at": "2026-12-23"},
        {"sequence": False},
        {"sequence": 0},
        {"sequence": -1},
        {"sequence": 1.5},
        {"sequence": 10**400},
    )
    for overrides in invalid:
        with pytest.raises((TypeError, ValueError)):
            _fact(**overrides)
    with pytest.raises(TypeError):
        deletion.is_revoked(cast(Any, object()), DIGEST, ())
    with pytest.raises(ValueError):
        deletion.is_revoked(OWNER, "sha256:bad", ())
    with pytest.raises(TypeError):
        deletion.is_revoked(OWNER, DIGEST, cast(Any, (object(),)))


def test_revocation_reference_rejections_and_mapping_are_stable() -> None:
    assert deletion.revocation_reference(()) is None
    with pytest.raises(TypeError):
        deletion.revocation_reference(cast(Any, [_fact()]))
    with pytest.raises(ValueError):
        deletion.revocation_reference((_fact(), _fact(sequence=2)))
    with pytest.raises(ValueError):
        deletion.revocation_reference((_fact(), _fact(revocation_id="revocation-2")))
    reference = deletion.RevocationFactReference("index:1", DIGEST, 1)
    mapping = reference.to_mapping()
    mapping["watermark"] = 99
    assert reference.to_mapping()["watermark"] == 1
    bad_values = (
        ("index:1", "bad", 1),
        ("index:1", DIGEST, False),
        ("index:1", DIGEST, 0),
        ("index:1", DIGEST, -1),
        ("", DIGEST, 1),
        (_Text("index:1"), DIGEST, 1),
    )
    for values in bad_values:
        with pytest.raises((TypeError, ValueError)):
            deletion.RevocationFactReference(*values)


def test_deletion_plan_normalization_immutability_and_rejections() -> None:
    identity = _identity()
    blocked = _NOW.astimezone(timezone(timedelta(hours=8)))
    plan = deletion.DeletionPlan(identity, blocked, (_C, _B, _C), (_D, _A, _A))
    assert plan.cleanup_candidate_digests == (_B, _C)
    assert plan.retained_digests == (_A, _D)
    assert plan.blocked_at == _NOW and plan.blocked_at.tzinfo is UTC
    assert plan.cleanup_scheduled_at is None
    assert plan.identity == identity and plan.identity is not identity
    with pytest.raises(FrozenInstanceError):
        cast(Any, plan).blocked_at = _NOW
    assert {field.name for field in dataclasses.fields(plan)} == {
        "identity",
        "blocked_at",
        "cleanup_candidate_digests",
        "retained_digests",
        "cleanup_scheduled_at",
    }
    bad_args = (
        (object(), _NOW, (), ()),
        (_IdentitySubclass(OWNER, "skill-a", "version-a", DIGEST, "lock:7"), _NOW, (), ()),
        (identity, _NOW, [_A], ()),
        (identity, _NOW, ("bad",), ()),
        (identity, _NOW, (_A,), (_A,)),
        (identity, datetime(2026, 12, 23), (), ()),
        (identity, _NOW, (), (), datetime(2026, 12, 23)),
        (identity, _NOW, (), (), _NOW - timedelta(seconds=1)),
    )
    for args in bad_args:
        with pytest.raises((TypeError, ValueError)):
            deletion.DeletionPlan(*cast(Any, args))
    forged = object.__new__(release.ReleaseIdentity)
    for name, value in (
        ("scope", OWNER),
        ("skill_id", "skill-a"),
        ("version_id", "version-a"),
        ("content_digest", "sha256:bad"),
        ("lock_reference", "lock:7"),
    ):
        object.__setattr__(forged, name, value)
    with pytest.raises(ValueError):
        deletion.DeletionPlan(forged, _NOW, (), ())
    scheduled = deletion.DeletionPlan(
        identity, blocked, (_B,), (_A,), _NOW.astimezone(timezone(timedelta(hours=8)))
    )
    assert scheduled.cleanup_scheduled_at == _NOW
    assert scheduled.cleanup_scheduled_at is not None
    assert scheduled.cleanup_scheduled_at.tzinfo is UTC


def test_blocks_new_resolution_boundary_and_forged_plan() -> None:
    plan = deletion.DeletionPlan(_identity(), _NOW, (_B,), (_A,))
    assert deletion.blocks_new_resolution(plan, at=_NOW - timedelta(microseconds=1)) is False
    assert deletion.blocks_new_resolution(plan, at=_NOW) is True
    assert deletion.blocks_new_resolution(plan, at=_NOW + timedelta(seconds=1)) is True
    with pytest.raises(ValueError):
        deletion.blocks_new_resolution(plan, at=datetime(2026, 12, 23))
    with pytest.raises(TypeError):
        deletion.blocks_new_resolution(cast(Any, object()), at=_NOW)
    forged = object.__new__(deletion.DeletionPlan)
    for name, value in (
        ("identity", object()),
        ("blocked_at", _NOW),
        ("cleanup_candidate_digests", (_A,)),
        ("retained_digests", (_A,)),
        ("cleanup_scheduled_at", None),
    ):
        object.__setattr__(forged, name, value)
    with pytest.raises(TypeError):
        deletion.blocks_new_resolution(forged, at=_NOW)


def test_schedule_cleanup_default_repeat_and_rejections() -> None:
    plan = deletion.plan_deletion(
        _chain()["published"],
        blocked_at=_NOW,
        artifact_digests=(_C, _A, _B, _A),
        retained_digests=(_A,),
    )
    default = deletion.schedule_cleanup(plan, at=_NOW)
    assert default is not plan and default.cleanup_scheduled_at == _NOW
    assert default.cleanup_candidate_digests == plan.cleanup_candidate_digests
    assert default.retained_digests == plan.retained_digests
    repeated = deletion.schedule_cleanup(
        default, at=_NOW + timedelta(minutes=1), latest_retained_digests=(_B,)
    )
    assert repeated.cleanup_candidate_digests == (_C,)
    assert repeated.retained_digests == (_A, _B)
    assert repeated.blocked_at == plan.blocked_at == _NOW
    assert default.cleanup_candidate_digests == (_B, _C)
    assert plan.cleanup_scheduled_at is None
    with pytest.raises(ValueError):
        deletion.schedule_cleanup(plan, at=_NOW - timedelta(microseconds=1))
    with pytest.raises(TypeError):
        deletion.schedule_cleanup(cast(Any, object()), at=_NOW)
    with pytest.raises(TypeError):
        deletion.schedule_cleanup(plan, at=_NOW, latest_retained_digests=cast(Any, [_B]))


def test_public_surface_and_independent_revocation_do_not_change_release() -> None:
    assert set(deletion.__all__) == {
        "DeletionPlan",
        "RevocationFact",
        "RevocationFactReference",
        "blocks_new_resolution",
        "is_revoked",
        "plan_deletion",
        "revocation_reference",
        "schedule_cleanup",
    }
    stage = _chain()["published"]
    before = (stage.status, stage.evidence, stage.proof_id)
    assert deletion.is_revoked(OWNER, DIGEST, (_fact(),))
    plan = deletion.plan_deletion(
        stage, blocked_at=_NOW, artifact_digests=(_C, _A), retained_digests=(_A,)
    )
    assert (stage.status, stage.evidence, stage.proof_id) == before
    assert "revoked" not in {field.name for field in dataclasses.fields(plan)}
    assert not hasattr(stage, "revoked")
    assert all(item.value != "revoked" for item in release.ReleaseState)
