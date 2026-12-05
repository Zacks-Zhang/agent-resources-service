"""领域层单元：校验基元、不可变模型、任务租约/终态与 scope 的失败分支。"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta
from typing import Any, cast
from uuid import UUID

import pytest
from memory.manual.support import CALLER_A, NOW, make_space

from ars.domains.memory.domain import (
    ActorKind,
    CallerScope,
    ChangeType,
    Episode,
    ExternalCleanup,
    ItemDetail,
    ItemKind,
    ItemStatus,
    MemoryItem,
    MemoryRevision,
    MemoryScope,
    MemoryScopeRef,
    MemoryTask,
    NarrowedScope,
    Provenance,
    ProvenanceKind,
    Resolution,
    RevisionState,
    ScopeViolation,
    SearchPage,
    SearchQuery,
    Sensitivity,
    SpaceStatus,
    StoredResponse,
    TaskKind,
    TaskStatus,
    memory_event,
)
from ars.domains.memory.domain import _validation as validation
from ars.domains.memory.domain.tasks import ExportArtifact
from ars.kernel.events.models import digest

DIGEST = "sha256:" + "1" * 64
ITEM_ID = UUID(int=1)
TASK_ID = UUID(int=2)
EPISODE_ID = UUID(int=3)
HOUR = timedelta(hours=1)
TRACE_ID_LENGTH = 32


def _item(**changes: Any) -> MemoryItem:
    base = MemoryItem(
        caller=CALLER_A,
        space_id="space-1",
        item_id=ITEM_ID,
        kind=ItemKind.SEMANTIC,
        content="正文",
        scope=MemoryScopeRef(),
        valid_from=NOW,
        valid_until=None,
        importance=10,
        status=ItemStatus.ACTIVE,
        revision=1,
        observed_at=NOW,
        created_at=NOW,
        updated_at=NOW,
    )
    return replace(base, **changes) if changes else base


def _revision(**changes: Any) -> MemoryRevision:
    base = MemoryRevision(
        caller=CALLER_A,
        space_id="space-1",
        item_id=ITEM_ID,
        revision=1,
        parent_revision=None,
        change_type=ChangeType.CREATE,
        state=RevisionState.CURRENT,
        resolution=Resolution.ACCEPTED,
        content="正文",
        valid_from=NOW,
        valid_until=None,
        importance=10,
        item_status=ItemStatus.ACTIVE,
        reason="created",
        actor_ref="CALLER_ONLY:caller-a",
        created_at=NOW,
    )
    return replace(base, **changes) if changes else base


def _task(**changes: Any) -> MemoryTask:
    base = MemoryTask(
        caller=CALLER_A,
        space_id="space-1",
        task_id=TASK_ID,
        kind=TaskKind.FORGET,
        status=TaskStatus.QUEUED,
        request_hash=DIGEST,
        owner_digest=DIGEST,
        authz_context_hash=DIGEST,
        attempt=0,
        deadline_at=NOW + HOUR,
        lease_owner=None,
        lease_epoch=0,
        fencing_epoch=0,
        acquired_at=None,
        lease_expires_at=None,
        heartbeat_at=None,
        started_at=None,
        finished_at=None,
        external_cleanup=ExternalCleanup.PENDING_RECONCILIATION,
        result_ref=None,
        error_code=None,
        max_items=None,
        created_at=NOW,
        updated_at=NOW,
    )
    return replace(base, **changes) if changes else base


@pytest.mark.parametrize(
    ("call", "message"),
    [
        (lambda: validation.ensure_identifier("bad id", "space_id"), "safe identifier"),
        (lambda: validation.ensure_identifier(cast(Any, 1), "space_id"), "safe identifier"),
        (lambda: validation.ensure_nonempty(" padded", "name"), "non-empty trimmed"),
        (lambda: validation.ensure_nonempty("a\x00b", "name"), "non-empty trimmed"),
        (lambda: validation.ensure_text("", "content"), "non-empty string"),
        (lambda: validation.ensure_text("x" * 5, "content", limit=4), "must not exceed 4"),
        (lambda: validation.ensure_digest("sha1:abc", "digest"), "sha256 digest"),
        (lambda: validation.ensure_aware(datetime(2026, 1, 1), "at"), "timezone-aware"),
        (lambda: validation.ensure_aware(cast(Any, "now"), "at"), "timezone-aware"),
        (lambda: validation.ensure_positive(True, "n"), "positive integer"),
        (lambda: validation.ensure_positive(0, "n"), "positive integer"),
        (lambda: validation.ensure_positive(-1, "n", allow_zero=True), "non-negative integer"),
        (lambda: validation.ensure_bounded(True, "n", minimum=1, maximum=2), "between 1 and 2"),
        (lambda: validation.ensure_bounded(3, "n", minimum=1, maximum=2), "between 1 and 2"),
        (lambda: validation.ensure_json_object({1: "x"}, "body"), "JSON object"),
        (lambda: validation.ensure_json_object("x", "body"), "JSON object"),
        (lambda: validation.require_instance("x", CallerScope, "caller"), "must be a CallerScope"),
        (lambda: validation.ensure_optional_aware(datetime(2026, 1, 1), "at"), "timezone-aware"),
    ],
)
def test_validation_primitives_reject_invalid_values(call: Any, message: str) -> None:
    with pytest.raises((ValueError, TypeError), match=message):
        call()


def test_validation_primitives_accept_boundary_values() -> None:
    validation.ensure_identifier("a" * 256, "space_id")
    validation.ensure_nonempty("ok", "name")
    validation.ensure_text("x" * 4, "content", limit=4)
    validation.ensure_digest(DIGEST, "digest")
    validation.ensure_positive(0, "n", allow_zero=True)
    validation.ensure_bounded(2, "n", minimum=1, maximum=2)
    assert validation.ensure_json_object({"a": 1}, "body") == {"a": 1}
    validation.ensure_optional_aware(None, "at")


def test_caller_scope_and_memory_scope_validate_identity() -> None:
    with pytest.raises(ValueError, match="tenant_id"):
        CallerScope("", "caller-a")
    with pytest.raises(ValueError, match="space_id"):
        MemoryScope(CALLER_A, "bad space", MemoryScopeRef())
    with pytest.raises(TypeError, match="caller must be a CallerScope"):
        MemoryScope(cast(Any, "tenant-1"), "space-1", MemoryScopeRef())
    with pytest.raises(TypeError, match="ref must be a MemoryScopeRef"):
        MemoryScope(CALLER_A, "space-1", cast(Any, "ref"))
    assert CALLER_A.key == ("tenant-1", "caller-a")
    scope = MemoryScope(CALLER_A, "space-1", MemoryScopeRef())
    assert scope.key == ("tenant-1", "caller-a", "space-1")


def test_scope_ref_groups_must_be_complete_and_bounded() -> None:
    with pytest.raises(ValueError, match="user scope must be complete"):
        MemoryScopeRef(user_issuer="https://idp.example")
    with pytest.raises(ValueError, match="agent scope must be complete"):
        MemoryScopeRef(agent_issuer="https://issuer.example")
    with pytest.raises(ValueError, match="session scope must be complete"):
        MemoryScopeRef(session_issuer="https://issuer.example", session_id="s")
    with pytest.raises(ValueError, match="user scope must not exceed"):
        MemoryScopeRef(user_issuer="https://idp.example", user_subject="u" * 256)
    with pytest.raises(ValueError, match="user scope"):
        MemoryScopeRef(user_issuer="https://idp.example", user_subject=" u")
    caller_level = MemoryScopeRef()
    assert caller_level.is_caller_level
    assert caller_level.to_mapping() == {"user": None, "agent": None, "session": None}
    actor_ref = MemoryScopeRef(
        user_issuer="https://idp.example",
        user_subject="user-a",
        agent_issuer="https://issuer.example",
        agent_id="agent-a",
        session_issuer="https://issuer.example",
        session_id="session-a",
        session_epoch="7",
    )
    assert not actor_ref.is_caller_level
    assert actor_ref.user == {"issuer": "https://idp.example", "subject": "user-a"}
    assert actor_ref.agent == {"issuer": "https://issuer.example", "id": "agent-a"}
    assert actor_ref.session is not None
    assert actor_ref.session["epoch"] == "7"


def test_narrowing_rejects_widening_and_inconsistent_construction() -> None:
    actor = MemoryScopeRef(
        user_issuer="https://idp.example",
        user_subject="user-a",
    )
    scope = MemoryScope(CALLER_A, "space-1", actor)
    narrowed = scope.narrow(user=actor.user, agent=None, session=None)
    assert narrowed.user == actor.user
    assert narrowed.cache_identity()["user"] == actor.user
    assert narrowed.cache_identity()["ref"] == actor.to_mapping()
    with pytest.raises(ScopeViolation):
        NarrowedScope(
            scope=scope,
            user={"issuer": "https://idp.example", "subject": "other"},
            agent=None,
            session=None,
        )
    with pytest.raises(TypeError, match="scope must be a MemoryScope"):
        NarrowedScope(scope=cast(Any, "scope-1"), user=None, agent=None, session=None)


def test_space_model_rejects_invalid_lifecycle() -> None:
    with pytest.raises(ValueError, match="retention_days"):
        replace(make_space(), retention_days=0)
    with pytest.raises(ValueError, match="forgotten_at"):
        replace(make_space(), status=SpaceStatus.FORGOTTEN)
    with pytest.raises(ValueError, match="forgotten_at"):
        replace(make_space(), forgotten_at=NOW)


def _episode(**changes: Any) -> Episode:
    base = Episode(
        caller=CALLER_A,
        space_id="space-1",
        episode_id=EPISODE_ID,
        actor_kind=ActorKind.USER,
        actor_ref="user-1",
        occurred_at=NOW,
        observed_at=NOW,
        source_ref="chat://1",
        sensitivity=Sensitivity.NORMAL,
        content="正文",
        content_digest=digest({"content": "正文"}),
        created_at=NOW,
    )
    return replace(base, **changes) if changes else base


def test_episode_and_provenance_models_validate_content_and_sources() -> None:
    with pytest.raises(ValueError, match="content_digest does not match"):
        _episode(content="另一个正文")
    with pytest.raises(ValueError, match="content must not exceed"):
        _episode(content="x" * 16385)
    with pytest.raises(ValueError, match="source_ref must not exceed"):
        _episode(source_ref="x" * 1025)
    with pytest.raises(ValueError, match="episode_id must be set exactly"):
        Provenance(ITEM_ID, ProvenanceKind.EPISODE, "chat://1", None)
    with pytest.raises(ValueError, match="episode_id must be set exactly"):
        Provenance(ITEM_ID, ProvenanceKind.DOCUMENT, "doc://1", EPISODE_ID)
    with pytest.raises(TypeError, match="provenance_id must be a UUID"):
        Provenance(cast(Any, "1"), ProvenanceKind.DOCUMENT, "doc://1", None)


def test_item_model_rejects_invalid_window_importance_and_tombstone() -> None:
    with pytest.raises(ValueError, match="valid_until must be after valid_from"):
        _item(valid_until=NOW)
    with pytest.raises(ValueError, match="valid_until must be timezone-aware"):
        _item(valid_until=cast(Any, datetime(2026, 1, 1)))
    with pytest.raises(ValueError, match="importance"):
        _item(importance=101)
    with pytest.raises(ValueError, match="tombstoned_at must be set exactly"):
        _item(status=ItemStatus.FORGOTTEN)
    with pytest.raises(ValueError, match="tombstoned_at must be set exactly"):
        _item(tombstoned_at=NOW)
    with pytest.raises(TypeError, match="scope must be a MemoryScopeRef"):
        _item(scope=cast(Any, None))


def test_item_detail_and_revision_models_validate_types() -> None:
    with pytest.raises(TypeError, match="item must be a MemoryItem"):
        ItemDetail(cast(Any, "item"), ())
    with pytest.raises(ValueError, match="current and superseded revisions must be accepted"):
        _revision(resolution=Resolution.PENDING)
    with pytest.raises(ValueError, match="revision must be a positive integer"):
        _revision(revision=0)


def test_search_query_and_page_validate_inputs() -> None:
    with pytest.raises(TypeError, match="valid_only must be a boolean"):
        SearchQuery("space-1", as_of=None, valid_only=cast(Any, 1), top_k=1, query=None, kind=None)
    with pytest.raises(ValueError, match="as_of must be set exactly"):
        SearchQuery("space-1", as_of=None, valid_only=True, top_k=1, query=None, kind=None)
    with pytest.raises(ValueError, match="query must not be blank"):
        SearchQuery("space-1", as_of=None, valid_only=False, top_k=1, query="   ", kind=None)
    with pytest.raises(ValueError, match="query must not exceed"):
        SearchQuery("space-1", as_of=None, valid_only=False, top_k=1, query="x" * 1025, kind=None)
    with pytest.raises(TypeError, match="kind must be a ItemKind"):
        SearchQuery(
            "space-1",
            as_of=None,
            valid_only=False,
            top_k=1,
            query=None,
            kind=cast(Any, "semantic"),
        )
    with pytest.raises(ValueError, match="space_revision must be a positive integer"):
        SearchPage("space-1", 0, ())
    with pytest.raises(TypeError, match="search item must be a MemoryItem"):
        SearchPage("space-1", 1, (cast(Any, "item"),))
    with pytest.raises(ValueError, match="as_of must be timezone-aware"):
        SearchQuery(
            "space-1", as_of=datetime(2026, 1, 1), valid_only=True, top_k=1, query=None, kind=None
        )


def test_stored_response_validates_hash_status_and_identity() -> None:
    base = StoredResponse(
        operation="space.create",
        idempotency_key="k",
        request_hash=DIGEST,
        status_code=201,
        body={"ok": True},
        principal_digest=DIGEST,
        space_id="space-1",
    )
    assert base.body == {"ok": True}
    with pytest.raises(ValueError, match="request_hash must be a sha256 digest"):
        replace(base, request_hash="sha256:abc")
    with pytest.raises(ValueError, match="status_code must be an integer"):
        replace(base, status_code=99)
    with pytest.raises(ValueError, match="body must be a JSON object"):
        replace(base, body=cast(Any, "nope"))
    with pytest.raises(ValueError, match="principal_digest must be a sha256 digest"):
        replace(base, principal_digest="x")
    with pytest.raises(ValueError, match="space_id is not a safe identifier"):
        replace(base, space_id="bad space")


def test_task_model_enforces_lease_shape() -> None:
    with pytest.raises(ValueError, match="lease times must be null"):
        _task(acquired_at=NOW)
    with pytest.raises(ValueError, match="acquired_at must be set when lease_owner is set"):
        _task(lease_owner="worker", status=TaskStatus.RUNNING, started_at=NOW)
    with pytest.raises(ValueError, match="lease_expires_at must be timezone-aware"):
        _task(
            lease_owner="worker",
            status=TaskStatus.RUNNING,
            started_at=NOW,
            acquired_at=NOW,
            lease_expires_at=cast(Any, datetime(2026, 1, 1)),
            heartbeat_at=NOW,
        )
    with pytest.raises(ValueError, match="lease_epoch must be a non-negative integer"):
        _task(lease_epoch=-1)
    with pytest.raises(ValueError, match="only a running task may hold a lease"):
        _task(lease_owner="worker", acquired_at=NOW, lease_expires_at=NOW, heartbeat_at=NOW)
    with pytest.raises(ValueError, match="max_items must be a positive integer"):
        _task(max_items=0)


def test_task_model_enforces_terminal_shape() -> None:
    with pytest.raises(ValueError, match="finished_at must be set exactly"):
        _task(finished_at=NOW)
    with pytest.raises(ValueError, match="started_at must be set exactly"):
        _task(started_at=NOW)
    with pytest.raises(ValueError, match="result_ref must be a non-empty trimmed string"):
        _task(status=TaskStatus.SUCCEEDED, finished_at=NOW, started_at=NOW)
    with pytest.raises(ValueError, match="error_code must be null for a succeeded task"):
        _task(
            status=TaskStatus.SUCCEEDED,
            finished_at=NOW,
            started_at=NOW,
            result_ref="ars://memory/forget/x",
            error_code="x",
        )
    with pytest.raises(ValueError, match="error_code must be a non-empty trimmed string"):
        _task(status=TaskStatus.FAILED, finished_at=NOW, started_at=NOW)
    with pytest.raises(ValueError, match="result_ref must be null for a failed task"):
        _task(
            status=TaskStatus.FAILED,
            finished_at=NOW,
            started_at=NOW,
            error_code="forget_failed",
            result_ref="ars://memory/forget/x",
        )
    with pytest.raises(ValueError, match="result_ref and error_code must be null"):
        _task(result_ref="ars://memory/forget/x")
    with pytest.raises(ValueError, match="finished_at must be timezone-aware"):
        _task(
            status=TaskStatus.FAILED,
            finished_at=datetime(2026, 1, 1),
            started_at=NOW,
            error_code="x",
        )


def test_export_artifact_validates_document_and_size() -> None:
    base = ExportArtifact(CALLER_A, "space-1", TASK_ID, {"a": 1}, 0, NOW)
    assert base.document == {"a": 1}
    with pytest.raises(ValueError, match="document must be a JSON object"):
        replace(base, document=cast(Any, "doc"))
    with pytest.raises(ValueError, match="byte_size must be a non-negative integer"):
        replace(base, byte_size=-1)


def test_memory_event_rejects_forbidden_payload_keys() -> None:
    for key in ("content", "content_digest", "token", "assertion", "reason"):
        with pytest.raises(
            ValueError, match="must not carry content, credentials or free-text reasons"
        ):
            memory_event(CALLER_A, "space-1", "memory.space.created", {key: "x"}, occurred_at=NOW)


def test_memory_event_builds_kernel_aggregate() -> None:
    event = memory_event(
        CALLER_A, "space-1", "memory.space.created", {"revision": 1}, occurred_at=NOW
    )
    assert event.aggregate.domain == "memory"
    assert event.schema_version == "1.0.0"
    assert event.payload_hash == digest({"revision": 1})
    assert len(event.trace_id) == TRACE_ID_LENGTH
    assert event.occurred_at == NOW
