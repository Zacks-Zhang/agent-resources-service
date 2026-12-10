"""领域与 provider 单元：校验基元、模型/端口/scope/任务的防御分支、围栏代码块与 PEP 562 导出。"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime
from typing import Any, cast
from uuid import UUID, uuid4

import pytest
from knowledge.text.support import NOW
from knowledge.text.test_domain_task_units import _task
from knowledge.text.test_knowledge_domain_units import _base, _document

from ars.domains.knowledge import providers
from ars.domains.knowledge.domain import (
    AclRef,
    AclVisibility,
    ChunkingConfig,
    CleanupStatus,
    DocumentStatus,
    IndexConfig,
    IndexRevision,
    IndexRevisionStatus,
    ListRequest,
    MimeKind,
    StageName,
    StageProgress,
    StageStatus,
    TaskKind,
)
from ars.domains.knowledge.domain import _validation as validation
from ars.domains.knowledge.domain.tasks import FailedDocument, initial_stages
from ars.domains.knowledge.providers import CAPABILITIES, ChunkDraft, ParseError, parse_and_chunk
from ars.domains.knowledge.providers.parsing import _markdown_sections

DIGEST = "sha256:" + "e" * 64
NAIVE = datetime(2026, 12, 5, 12, 0)
LONG_DIMENSION = "x" * 256
ABSENT_TASK = UUID(int=77)
FENCE = chr(96) * 3
EXPORT_COUNT = 7
MIN_CHUNK_CHARS = 64


def test_validation_primitives_reject_bad_shapes() -> None:
    validation.ensure_hex_digest("a" * 64, "value")
    with pytest.raises(ValueError, match="hexadecimal"):
        validation.ensure_hex_digest(DIGEST, "value")
    validation.ensure_aware(NOW, "moment")
    with pytest.raises(ValueError, match="timezone-aware"):
        validation.ensure_aware(NAIVE, "moment")
    validation.ensure_bounded(5, "count", minimum=1, maximum=10)
    for value in (True, 0, 11):
        with pytest.raises(ValueError, match="between 1 and 10"):
            validation.ensure_bounded(value, "count", minimum=1, maximum=10)


def test_model_guards_for_revisions_and_cleanup_shape() -> None:
    revision = IndexRevision(
        caller=_base().caller,
        kb_id=UUID(int=1),
        index_revision=1,
        config=IndexConfig(),
        status=IndexRevisionStatus.BUILDING,
        created_at=NOW,
    )
    with pytest.raises(ValueError, match="index_revision must be positive"):
        replace(revision, index_revision=0)
    with pytest.raises(ValueError, match="revision must be positive"):
        _document(revision=0)
    with pytest.raises(ValueError, match="cleanup_status must be not_required"):
        _document(cleanup_status=CleanupStatus.CONFIRMED)
    assert _document().status is DocumentStatus.ACTIVE
    assert _base().cleanup_status is CleanupStatus.NOT_REQUIRED


def test_list_request_validates_optional_ids_and_limit() -> None:
    assert ListRequest(kb_id=None, limit=1, after=None).limit == 1
    with pytest.raises(TypeError):
        ListRequest(kb_id=cast(Any, "not-a-uuid"))
    for limit in (0, 101, True):
        with pytest.raises(ValueError, match="limit must be between"):
            ListRequest(limit=cast(Any, limit))
    with pytest.raises(TypeError):
        ListRequest(after=cast(Any, "not-a-uuid"))
    assert ListRequest(kb_id=uuid4(), after=uuid4()).after is not None


def test_visibility_and_acl_dimension_guards() -> None:
    with pytest.raises(TypeError, match="acl must be an AclRef"):
        AclVisibility(acl=cast(Any, "not-an-acl"), user=None, agent=None, session=None)
    with pytest.raises(ValueError, match="must not exceed"):
        AclRef(user_issuer=LONG_DIMENSION, user_subject="user-a")


def test_task_guards_for_stages_failures_and_lease_times() -> None:
    with pytest.raises(ValueError, match="stages must be a non-empty"):
        _task(stages=())
    with pytest.raises(TypeError, match="FailedDocument"):
        _task(failed_documents=cast(Any, ("x",)))
    with pytest.raises(ValueError, match="lease times must be null"):
        _task(acquired_at=NOW)
    cleanup = _task(
        kind=TaskKind.CLEANUP, index_revision=None, stages=initial_stages(TaskKind.CLEANUP)
    )
    with pytest.raises(ValueError, match="not part of this task"):
        cleanup.with_stage(StageProgress(StageName.PARSE, StageStatus.SUCCEEDED))
    assert FailedDocument(document_id=ABSENT_TASK, error_code="x").document_id == ABSENT_TASK
    assert ChunkingConfig(max_chars=MIN_CHUNK_CHARS, overlap_chars=0).max_chars == MIN_CHUNK_CHARS


def test_fenced_code_blocks_do_not_create_sections() -> None:
    text = f"# 标题\n\n{FENCE}md\n# 不是标题\n{FENCE}\n\n正文"
    sections = _markdown_sections(text)
    assert {path for path, _, _ in sections} == {"H1:标题"}
    drafts = parse_and_chunk(text, MimeKind.TEXT_MARKDOWN, IndexConfig())
    assert {draft.structure_path for draft in drafts} == {"H1:标题"}
    assert FENCE in "".join(draft.content for draft in drafts)


def test_provider_package_exports_are_lazy_and_fail_closed() -> None:

    assert providers.CAPABILITIES is CAPABILITIES
    assert providers.ChunkDraft is ChunkDraft
    assert providers.ParseError is ParseError
    assert callable(providers.parse_and_chunk)
    assert providers.KnowledgeProviderSPI is not None
    assert providers.ProviderCapabilities is not None
    assert providers.BuiltinKnowledgeProvider is not None
    assert len(providers.__all__) == EXPORT_COUNT
    with pytest.raises(AttributeError, match="has no attribute"):
        providers.__getattr__("missing_export")
