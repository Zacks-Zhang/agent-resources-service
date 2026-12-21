from __future__ import annotations

from dataclasses import FrozenInstanceError
from datetime import UTC, datetime
from typing import Any, cast

import pytest
from pytest_bdd import given, scenarios, then, when

from ars.contracts.canonicalization import sha256_digest
from ars.domains.skill import event_models as e
from ars.domains.skill.artifact_digest import version_content_digest
from ars.domains.skill.artifact_errors import ArtifactNotFound
from ars.domains.skill.artifact_models import SkillSource, SkillVersion
from ars.domains.skill.artifact_scope import CallerScope
from ars.domains.skill.file_models import SkillFile, SkillFileRole
from ars.domains.skill.scan_types import ScanState
from ars.kernel.events.models import Aggregate, EventDraft

scenarios("../../../features/skill/event_models.feature")
DA, DB = "sha256:" + "a" * 64, "sha256:" + "b" * 64
AT, TRACE = datetime(2026, 12, 22, 3, tzinfo=UTC), "1" * 32
ET, SC, ST = e.SkillEventType, e.SkillSourceChange, ScanState
SP, VP, R = e.SkillSourceChangedPayload, e.SkillVersionCreatedPayload, e.SkillArtifactRevokedPayload


def _c(caller: str = "caller") -> CallerScope:
    return CallerScope("tenant", caller)


# fmt: off
PAYLOAD = e.SkillSourceChangedPayload("source-1", 2, True, SC.UPDATED)
EVENT_ARGS: dict[str, Any] = {"caller": _c(), "aggregate_id": "source-1",
    "event_type": ET.SOURCE_CHANGED,
    "occurred_at": AT, "event_id": "event-1", "trace_id": TRACE, "payload": PAYLOAD}
ENV: dict[str, Any] = {"event_id": "e", "trace_id": TRACE, "occurred_at": AT}


def _source(caller: CallerScope | None = None, revision: int = 2) -> SkillSource:
    return SkillSource(caller or _c(), "source-1", "git", "namespace-1", revision=revision)


def _version(caller: CallerScope | None = None) -> SkillVersion:
    file = SkillFile("SKILL.md", DA, 3, SkillFileRole.INSTRUCTIONS)
    manifest, entry = {"name": "demo"}, "SKILL.md"
    digest = version_content_digest(format_version="1.0", manifest=manifest,
        entrypoint=entry, files=(file,))
    return SkillVersion(caller or _c(), "version-1", "skill-1", "1.0", manifest, entry, (file,),
        digest, "rev-1", ST.PASSED)


def _source_event(caller: CallerScope | None = None, revision: int = 2) -> e.SkillEvent:
    return e.SkillEvent.source_changed(caller or _c(), _source(caller, revision), SC.SYNCED,
        event_id="event-1", trace_id=TRACE, occurred_at=AT)


def _version_event(caller: CallerScope | None = None) -> e.SkillEvent:
    return e.SkillEvent.version_created(caller or _c(), _version(caller),
        event_id="event-2", trace_id=TRACE, occurred_at=AT)


def _revoked(caller: CallerScope | None = None, *, reason: str = "compromised",
        evidence_ref: str = "audit://1") -> e.SkillEvent:
    return e.SkillEvent.artifact_revoked(caller or _c(), "artifact-1", "revocation-1", DB,
        reason=reason, evidence_ref=evidence_ref, event_id="event-3",
        trace_id=TRACE, occurred_at=AT)


def _event(**changes: object) -> e.SkillEvent:
    return cast(Any, e.SkillEvent)(**(EVENT_ARGS | changes))


def _no(maker: object) -> None:
    with pytest.raises((TypeError, ValueError, ArtifactNotFound)):
        cast(Any, maker)()


@given("caller-bound source version and revocation inputs", target_fixture="event")
def fixture() -> e.SkillEvent:
    return _source_event()


@when("controlled factories create events and kernel drafts", target_fixture="draft")
def build(event: e.SkillEvent) -> EventDraft:
    return event.to_kernel_draft(_c())


@then("the explicit envelope and canonical payload hash remain stable")
def assert_build(event: e.SkillEvent, draft: EventDraft) -> None:
    assert draft.aggregate == Aggregate("skill", "tenant", "caller", "source-1")
    assert (draft.event_type, draft.schema_version, draft.trace_id) == (
        "skill.source.changed", "1.0.0", TRACE)
    assert draft.payload_hash == event.payload_hash == "sha256:" + sha256_digest(draft.payload)


def test_payload_and_event_validation() -> None:
    assert [v.value for v in ET] == [
        "skill.source.changed", "skill.version.created", "skill.artifact.revoked"]
    assert [v.value for v in SC] == ["created", "updated", "synced", "revoked"]
    source = e.SkillSourceChangedPayload("source-1", 2, False, SC.CREATED)
    version = e.SkillVersionCreatedPayload("skill-1", "version-1", DA, ST.FAILED)
    revoked = e.SkillArtifactRevokedPayload("revocation-1", DB, "r" * 1024, "e" * 2048)
    for value, field in ((source, "revision"), (version, "scan_state"), (revoked, "reason")):
        with pytest.raises(FrozenInstanceError):
            setattr(value, field, "changed")
    invalid_source = (("bad id", 2, True, SC.CREATED), ("source-1", 0, True, SC.CREATED),
        ("source-1", 2, 1, SC.CREATED), ("source-1", 2, True, "created"))
    invalid_version = (("bad id", "version-1", DA, ST.PASSED),
        ("skill-1", "bad id", DA, ST.PASSED), ("skill-1", "version-1", "sha256:bad", ST.PASSED),
        ("skill-1", "version-1", DA, ST.PENDING), ("skill-1", "version-1", DA, "passed"))
    invalid_revoked = (("bad id", DB, "reason", "evidence"),
        ("revocation-1", "sha256:bad", "reason", "evidence"), ("revocation-1", DB, "", "evidence"),
        ("revocation-1", DB, "r" * 1025, "evidence"), ("revocation-1", DB, "reason", "e" * 2049))
    invalid_event = ({"caller": object()}, {"aggregate_id": "bad id"},
        {"event_type": "skill.source.changed"}, {"payload": {"content": "secret"}},
        {"occurred_at": AT.replace(tzinfo=None)}, {"event_id": "bad id"},
        {"trace_id": "0" * 32}, {"trace_id": "A" * 32}, {"trace_id": 1},
        {"event_type": ET.VERSION_CREATED})
    for cls, cases in ((SP, invalid_source), (VP, invalid_version), (R, invalid_revoked)):
        for values in cases:
            _no(lambda cls=cls, values=values: cast(Any, cls)(*values))
    raw = {"source_id": "source-1", "revision": 2, "enabled": True, "change": "updated"}
    assert _event().payload_hash == "sha256:" + sha256_digest(raw)
    for changes in invalid_event:
        _no(lambda changes=changes: _event(**changes))
    _no(lambda: _event(aggregate_id="source-other"))
    _no(lambda: e.SkillEvent(_c(), "skill-other", ET.VERSION_CREATED, AT, "e", TRACE, version))
    _no(lambda: ET("skill.unknown"))
    _no(lambda: _event().to_kernel_draft(cast(Any, "caller")))


def test_factories_and_cross_caller_boundaries() -> None:
    caller = _c()
    candidates = (_source_event(caller), _version_event(caller), _revoked(caller))
    assert [event.aggregate_id for event in candidates] == ["source-1", "skill-1", "artifact-1"]
    for event, kind in zip(candidates, ET, strict=True):
        assert event.event_type is kind and event.schema_version == "1.0.0"
        draft = event.to_kernel_draft(caller)
        assert draft.payload_hash == event.payload_hash
        cast(dict[str, Any], draft.payload)["content"] = "mutated"
        assert event.to_kernel_draft(caller).payload_hash == event.payload_hash
        with pytest.raises(ArtifactNotFound) as caught:
            event.to_kernel_draft(_c("other"))
        assert (caught.value.code, dict(caught.value.details)) == ("artifact_not_found", {})
    for maker in (
        lambda: cast(Any, e.SkillEvent.source_changed)(caller, object(), SC.CREATED, **ENV),
        lambda: cast(Any, e.SkillEvent.version_created)(caller, object(), **ENV),
        lambda: e.SkillEvent.source_changed(caller, _source(_c("other")), SC.CREATED, **ENV),
        lambda: e.SkillEvent.version_created(caller, _version(_c("other")), **ENV),
    ):
        _no(maker)


def test_invalid_events_fail_at_construction_not_hash_or_draft() -> None:
    caller = _c()
    cases = {
        "revision_payload": lambda: e.SkillEvent(caller, "source-1", ET.SOURCE_CHANGED,
            AT, "e", TRACE, e.SkillSourceChangedPayload("source-1", 10**400, True, SC.CREATED)),
        "revision_factory": lambda: _source_event(caller, 9007199254740993),
        "reason_surrogate": lambda: _revoked(caller, reason="bad\ud800"),
        "evidence_surrogate": lambda: _revoked(caller, evidence_ref="bad\udfff")}
    for name, make_event in cases.items():
        try:
            event = make_event()
        except ValueError:
            continue
        with pytest.raises(ValueError):
            _ = event.payload_hash
        with pytest.raises(ValueError):
            _ = event.to_kernel_draft(caller)
        raise AssertionError(f"{name}: constructed; hash/draft failed late")
