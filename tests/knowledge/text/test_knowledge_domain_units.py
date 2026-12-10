"""领域单元：模型不变量、ACL 分组/收窄/二次校验与 CallerScope 的失败分支。"""

from __future__ import annotations

from dataclasses import replace
from typing import Any, cast
from uuid import UUID, uuid4

import pytest
from knowledge.text.support import (
    CALLER_A,
    IDP,
    ISSUER,
    NOW,
    caller_only_actor,
    make_identity,
    verified_actor,
)

from ars.domains.knowledge.domain import (
    BUILTIN_PARSER,
    PROVIDER_ID,
    AclRef,
    AclVisibility,
    CallerScope,
    Chunk,
    ChunkHit,
    ChunkingConfig,
    CleanupStatus,
    Document,
    DocumentStatus,
    DocumentVersion,
    IndexConfig,
    IndexRevision,
    IndexRevisionStatus,
    KnowledgeBase,
    KnowledgeBaseStatus,
    MimeKind,
    ParseStatus,
    RetrievalMode,
    ScopeViolation,
    SourceKind,
    UploadSession,
    UploadStatus,
)

DIGEST = "sha256:" + "b" * 64
KB_ID = UUID(int=10)
DOCUMENT_ID = UUID(int=11)
VERSION_ID = UUID(int=12)
ACTOR_MAPPING: dict[str, Any] = {
    "user": {"issuer": IDP, "subject": "user-a"},
    "agent": {"issuer": ISSUER, "id": "agent-user-a"},
    "session": {"issuer": ISSUER, "id": "session-user-a", "epoch": "7"},
}
MID_SCORE = 0.5


def _acl() -> AclRef:
    return AclRef.from_mapping(ACTOR_MAPPING)


def _base(**changes: Any) -> KnowledgeBase:
    fields: dict[str, Any] = {
        "caller": CALLER_A,
        "kb_id": KB_ID,
        "name": "知识库",
        "retrieval_mode": RetrievalMode.FULLTEXT,
        "default_top_k": 10,
        "target_index_revision": 1,
        "published_index_revision": None,
        "status": KnowledgeBaseStatus.ACTIVE,
        "revision": 1,
        "cleanup_status": CleanupStatus.NOT_REQUIRED,
        "created_at": NOW,
        "updated_at": NOW,
    }
    return KnowledgeBase(**{**fields, **changes})


def _document(**changes: Any) -> Document:
    fields: dict[str, Any] = {
        "caller": CALLER_A,
        "kb_id": KB_ID,
        "document_id": DOCUMENT_ID,
        "title": "文档",
        "source_kind": SourceKind.TEXT,
        "current_version": 1,
        "status": DocumentStatus.ACTIVE,
        "revision": 1,
        "cleanup_status": CleanupStatus.NOT_REQUIRED,
        "created_at": NOW,
        "updated_at": NOW,
    }
    return Document(**{**fields, **changes})


def _version(**changes: Any) -> DocumentVersion:
    fields: dict[str, Any] = {
        "caller": CALLER_A,
        "kb_id": KB_ID,
        "document_id": DOCUMENT_ID,
        "version_id": VERSION_ID,
        "version": 1,
        "content_digest": DIGEST,
        "mime_type": MimeKind.TEXT_PLAIN,
        "byte_size": 12,
        "object_key": "knowledge/tenant/caller/kb/document/version/abc",
        "acl": AclRef(),
        "parse_status": ParseStatus.PENDING,
        "created_at": NOW,
    }
    return DocumentVersion(**{**fields, **changes})


def _chunk(**changes: Any) -> Chunk:
    fields: dict[str, Any] = {
        "caller": CALLER_A,
        "kb_id": KB_ID,
        "document_id": DOCUMENT_ID,
        "version_id": VERSION_ID,
        "index_revision": 1,
        "chunk_id": uuid4(),
        "ordinal": 0,
        "content": "片段",
        "structure_path": "",
        "start_offset": 0,
        "end_offset": 2,
        "token_count": 1,
        "chunk_digest": DIGEST,
        "created_at": NOW,
    }
    return Chunk(**{**fields, **changes})


def test_chunking_config_bounds() -> None:
    assert ChunkingConfig(max_chars=64, overlap_chars=31) == ChunkingConfig(64, 31)
    for max_chars, overlap in ((63, 0), (8193, 0), (100, 50), (100, -1), (True, 0)):
        with pytest.raises(ValueError):
            ChunkingConfig(max_chars=max_chars, overlap_chars=overlap)


def test_index_config_freezes_parser_and_derives_digest() -> None:
    config = IndexConfig(chunking=ChunkingConfig(max_chars=300, overlap_chars=20))
    assert config.config_digest == IndexConfig(ChunkingConfig(300, 20)).config_digest
    assert config.config_digest != IndexConfig().config_digest
    assert config.to_mapping()["parser"] == BUILTIN_PARSER
    for changes in (
        {"parser": "external"},
        {"parser_version": "1.0"},
        {"embedding_model": "text-embedding"},
        {"filter_version": "acl-v2"},
    ):
        with pytest.raises(ValueError):
            IndexConfig(**cast(dict[str, Any], changes))


def test_knowledge_base_invariants() -> None:
    assert _base().published_index_revision is None
    deleted = _base(
        status=KnowledgeBaseStatus.DELETED,
        cleanup_status=CleanupStatus.PENDING,
        tombstoned_at=NOW,
    )
    assert deleted.tombstoned_at == NOW
    for changes in (
        {"tombstoned_at": NOW},
        {"status": KnowledgeBaseStatus.DELETED},
        {"cleanup_status": CleanupStatus.CONFIRMED},
        {"default_top_k": 0},
        {"default_top_k": 101},
        {"revision": 0},
        {"target_index_revision": 0},
        {"published_index_revision": 0},
        {"provider_id": "other-provider"},
        {"name": ""},
        {"name": "x" * 256},
    ):
        with pytest.raises(ValueError):
            _base(**changes)
    assert _base(published_index_revision=1).published_index_revision == 1


def test_document_and_version_invariants() -> None:
    assert _document().current_version == 1
    for changes in (
        {"tombstoned_at": NOW},
        {"status": DocumentStatus.DELETED},
        {"current_version": 0},
        {"title": "x" * 1025},
    ):
        with pytest.raises(ValueError):
            _document(**changes)
    for changes in (
        {"version": 0},
        {"content_digest": "md5:abc"},
        {"byte_size": 0},
        {"object_key": ""},
        {"mime_type": "application/pdf"},
    ):
        with pytest.raises((ValueError, TypeError)):
            _version(**changes)


def test_chunk_invariants() -> None:
    for changes in (
        {"ordinal": -1},
        {"content": ""},
        {"content": "a\x00b"},
        {"structure_path": "a\x00b"},
        {"start_offset": 5, "end_offset": 5},
        {"end_offset": 0},
        {"token_count": -1},
        {"chunk_digest": "abc"},
        {"embedding_model": "any"},
        {"index_revision": 0},
    ):
        with pytest.raises(ValueError):
            _chunk(**changes)
    chunk = _chunk()
    hit = ChunkHit(chunk=chunk, score=MID_SCORE)
    assert hit.score == MID_SCORE and hit.chunk is chunk
    with pytest.raises(ValueError):
        ChunkHit(chunk=_chunk(), score=1.5)
    with pytest.raises(TypeError):
        ChunkHit(chunk=cast(Any, "not-a-chunk"), score=0.5)


def test_index_revision_and_upload_session_invariants() -> None:
    revision = IndexRevision(
        caller=CALLER_A,
        kb_id=KB_ID,
        index_revision=1,
        config=IndexConfig(),
        status=IndexRevisionStatus.PUBLISHED,
        created_at=NOW,
        published_at=NOW,
    )
    assert revision.config_digest == revision.config.config_digest
    with pytest.raises(ValueError):
        replace(revision, published_at=None)
    with pytest.raises(ValueError):
        replace(revision, status=IndexRevisionStatus.BUILDING)
    session = UploadSession(
        caller=CALLER_A,
        kb_id=KB_ID,
        document_id=DOCUMENT_ID,
        version_id=VERSION_ID,
        upload_session_id=uuid4(),
        title="上传",
        mime_type=MimeKind.TEXT_MARKDOWN,
        declared_byte_size=10,
        declared_digest=DIGEST,
        object_key="knowledge/tenant/caller/kb/document/version/abc",
        status=UploadStatus.OPEN,
        expires_at=NOW.replace(minute=15),
        created_at=NOW,
    )
    assert session.status is UploadStatus.OPEN
    with pytest.raises(ValueError):
        replace(session, expires_at=NOW)
    with pytest.raises(ValueError):
        replace(session, declared_digest="sha256:short")


def test_acl_groups_must_be_complete_and_mapping_round_trips() -> None:
    acl = _acl()
    assert acl.to_mapping() == ACTOR_MAPPING
    assert not acl.is_caller_level
    assert AclRef().is_caller_level
    with pytest.raises(ValueError):
        AclRef(user_issuer=IDP)
    with pytest.raises(ValueError):
        AclRef(session_issuer=ISSUER, session_id="s")
    with pytest.raises(ValueError):
        AclRef.from_mapping({"user": {"issuer": IDP, "subject": 1}})
    with pytest.raises(ValueError):
        AclRef.from_mapping({"user": "not-an-object"})
    assert AclRef.from_mapping(AclRef().to_mapping()) == AclRef()


@pytest.mark.asyncio
async def test_acl_ref_from_actor_and_caller_only() -> None:
    actor = await verified_actor(make_identity())
    assert AclRef.from_actor(actor.actor_context).to_mapping() == ACTOR_MAPPING
    caller_only = await caller_only_actor()
    assert AclRef.from_actor(caller_only.actor_context).is_caller_level


def test_visibility_narrowing_only_accepts_actor_dimensions() -> None:
    acl = _acl()
    narrowed = AclVisibility.narrow(acl, user=ACTOR_MAPPING["user"], agent=None, session=None)
    assert narrowed.user == ACTOR_MAPPING["user"]
    assert narrowed.agent is None
    assert narrowed.cache_identity()["user"] == ACTOR_MAPPING["user"]
    for widening in (
        {"user": {"issuer": IDP, "subject": "user-b"}, "agent": None, "session": None},
        {"user": None, "agent": {"issuer": ISSUER, "id": "agent-other"}, "session": None},
        {
            "user": None,
            "agent": None,
            "session": {"issuer": ISSUER, "id": "session-user-a", "epoch": "8"},
        },
    ):
        with pytest.raises(ScopeViolation):
            AclVisibility.narrow(acl, **widening)
    with pytest.raises(ScopeViolation):
        AclVisibility.narrow(
            AclRef(), user={"issuer": IDP, "subject": "user-a"}, agent=None, session=None
        )


def test_visibility_permits_enforces_every_dimension() -> None:
    actor_acl = _acl()
    actor_visibility = AclVisibility.narrow(actor_acl, user=None, agent=None, session=None)
    assert actor_visibility.permits(AclRef())
    assert actor_visibility.permits(actor_acl)
    assert not actor_visibility.permits(replace(actor_acl, user_subject="user-b"))
    assert actor_visibility.permits(AclRef(agent_issuer=ISSUER, agent_id="agent-user-a"))
    assert not actor_visibility.permits(AclRef(agent_issuer=ISSUER, agent_id="agent-other"))
    caller_visibility = AclVisibility.narrow(AclRef(), user=None, agent=None, session=None)
    assert caller_visibility.permits(AclRef())
    assert not caller_visibility.permits(actor_acl)
    narrowed_user = AclVisibility.narrow(
        actor_acl, user=ACTOR_MAPPING["user"], agent=None, session=None
    )
    assert narrowed_user.permits(actor_acl)
    assert not narrowed_user.permits(replace(actor_acl, user_issuer=None, user_subject=None))


def test_caller_scope_rejects_unsafe_identifiers() -> None:
    assert CALLER_A.key == ("tenant-1", "caller-a")
    for tenant_id, caller_id in (("", "caller"), ("tenant", "-bad"), ("tenant", "a b")):
        with pytest.raises(ValueError):
            CallerScope(tenant_id, caller_id)
    assert PROVIDER_ID == "builtin-knowledge"
