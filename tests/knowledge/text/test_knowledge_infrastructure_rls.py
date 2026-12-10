"""基础设施门禁：迁移历史、FORCED RLS、跨 caller 不可见/不可写、chunk 幂等唯一键与约束。"""

from __future__ import annotations

from typing import Any
from uuid import UUID, uuid4

import pytest
from knowledge.text.runtime import KnowledgePostgres, caller_transaction
from knowledge.text.seeds import ChunkSeed, seed_chunks, seed_document, seed_knowledge_base
from knowledge.text.support import CALLER_A, CALLER_B, NOW
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from ars.domains.knowledge.domain import CallerScope

pytestmark = pytest.mark.asyncio

CALLER_TABLES = {
    "knowledge_bases",
    "index_revisions",
    "documents",
    "document_versions",
    "chunks",
    "upload_sessions",
    "knowledge_tasks",
    "retrieval_records",
    "knowledge_events",
    "knowledge_idempotency",
}
MIGRATION_FILE = "0001_knowledge_text.expand.sql"
DIGEST = "sha256:" + "a" * 64
SECOND_REVISION = 2
ONE_ROW = 1


async def _rows(postgres: KnowledgePostgres, statement: str, **params: Any) -> list[Any]:
    async with postgres.admin_engine.connect() as connection:
        return [tuple(row) for row in await connection.execute(text(statement), params)]


async def _count(postgres: KnowledgePostgres, scope: CallerScope, table: str) -> int:
    async with caller_transaction(postgres.app_factory, scope) as session:
        value = await session.scalar(text(f"SELECT count(*) FROM knowledge.{table}"))
    return int(value or 0)


async def _insert_task(
    postgres: KnowledgePostgres,
    scope: CallerScope,
    kb_id: UUID,
    *,
    status: str,
    lease_owner: str | None,
) -> None:
    async with caller_transaction(postgres.app_factory, scope) as session:
        await session.execute(
            text(
                """
                INSERT INTO knowledge.knowledge_tasks (
                    tenant_id, caller_id, kb_id, task_id, kind, document_ids, index_revision,
                    status, request_hash, owner_digest, authz_context_hash, deadline_at,
                    lease_owner, acquired_at, lease_expires_at, heartbeat_at, finished_at,
                    progress, created_at, updated_at
                ) VALUES (
                    :tenant_id, :caller_id, :kb_id, :task_id, 'ingest',
                    ARRAY[:document_id]::uuid[], 1,
                    :status, :digest, :digest, :digest, :now,
                    :lease_owner, :lease_owner_at, :lease_owner_at, :lease_owner_at, :finished_at,
                    '{}', :now, :now
                )
                """
            ),
            {
                "tenant_id": scope.tenant_id,
                "caller_id": scope.caller_id,
                "kb_id": kb_id,
                "task_id": uuid4(),
                "document_id": uuid4(),
                "status": status,
                "digest": DIGEST,
                "now": NOW,
                "lease_owner": lease_owner,
                "lease_owner_at": NOW if lease_owner else None,
                "finished_at": NOW if status in ("succeeded", "failed") else None,
            },
        )


async def test_migration_history_records_expand_phase(
    knowledge_postgres: KnowledgePostgres,
) -> None:
    rows = await _rows(
        knowledge_postgres,
        "SELECT phase, revision, file_name FROM knowledge._ars_migration_history",
    )
    assert rows == [("expand", "1", MIGRATION_FILE)]


async def test_every_caller_table_enables_and_forces_rls(
    knowledge_postgres: KnowledgePostgres,
) -> None:
    rows = await _rows(
        knowledge_postgres,
        """
        SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'knowledge' AND c.relkind = 'r'
          AND c.relname <> '_ars_migration_history'
        """,
    )
    flags = {name: (enabled, forced) for name, enabled, forced in rows}
    assert set(flags) == CALLER_TABLES
    assert all(value == (True, True) for value in flags.values())


async def test_runtime_role_cannot_bypass_rls(knowledge_postgres: KnowledgePostgres) -> None:
    rows = await _rows(
        knowledge_postgres,
        "SELECT rolsuper, rolbypassrls, rolcreaterole FROM pg_roles "
        "WHERE rolname = 'knowledge_app'",
    )
    assert rows == [(False, False, False)]
    owners = await _rows(
        knowledge_postgres,
        "SELECT DISTINCT tableowner FROM pg_tables WHERE schemaname = 'knowledge'",
    )
    assert owners == [("knowledge_migrator",)]


async def test_knowledge_app_without_caller_settings_reads_nothing(
    clean_knowledge: None, knowledge_postgres: KnowledgePostgres
) -> None:
    kb_id = await seed_knowledge_base(knowledge_postgres, CALLER_A)
    await seed_document(knowledge_postgres, CALLER_A, kb_id)
    async with knowledge_postgres.app_factory() as session:
        bases = await session.scalar(text("SELECT count(*) FROM knowledge.knowledge_bases"))
        documents = await session.scalar(text("SELECT count(*) FROM knowledge.documents"))
        versions = await session.scalar(text("SELECT count(*) FROM knowledge.document_versions"))
    assert (bases, documents, versions) == (0, 0, 0)
    assert await _count(knowledge_postgres, CALLER_A, "knowledge_bases") == ONE_ROW
    assert await _count(knowledge_postgres, CALLER_A, "documents") == ONE_ROW


async def test_same_uuids_in_other_caller_are_invisible(
    clean_knowledge: None, knowledge_postgres: KnowledgePostgres
) -> None:
    kb_id = await seed_knowledge_base(knowledge_postgres, CALLER_B)
    seeded = await seed_document(knowledge_postgres, CALLER_B, kb_id)
    await seed_chunks(knowledge_postgres, CALLER_B, seeded, [ChunkSeed("caller b private needle")])
    hidden = [
        await _count(knowledge_postgres, CALLER_A, table)
        for table in ("knowledge_bases", "documents", "document_versions", "chunks")
    ]
    own = [
        await _count(knowledge_postgres, CALLER_B, table)
        for table in ("knowledge_bases", "documents", "document_versions", "chunks")
    ]
    assert hidden == [0, 0, 0, 0]
    assert own == [ONE_ROW] * 4


async def test_rls_rejects_cross_caller_writes(
    clean_knowledge: None, knowledge_postgres: KnowledgePostgres
) -> None:
    async with caller_transaction(knowledge_postgres.app_factory, CALLER_A) as session:
        with pytest.raises(DBAPIError):
            await session.execute(
                text(
                    """
                    INSERT INTO knowledge.knowledge_bases (
                        tenant_id, caller_id, kb_id, name, provider_id, provider_revision,
                        retrieval_mode, default_top_k, target_index_revision, status, revision,
                        cleanup_status, created_at, updated_at
                    ) VALUES (
                        :tenant_id, :caller_id, :kb_id, 'smuggled', 'builtin-knowledge', '1.0.0',
                        'fulltext', 10, 1, 'active', 1, 'not_required', :now, :now
                    )
                    """
                ),
                {
                    "tenant_id": CALLER_B.tenant_id,
                    "caller_id": CALLER_B.caller_id,
                    "kb_id": uuid4(),
                    "now": NOW,
                },
            )


async def test_chunk_idempotency_key_is_scoped_per_index_revision(
    clean_knowledge: None, knowledge_postgres: KnowledgePostgres
) -> None:
    kb_id = await seed_knowledge_base(knowledge_postgres, CALLER_A)
    seeded = await seed_document(knowledge_postgres, CALLER_A, kb_id)
    entry = ChunkSeed("idempotent chunk body")
    await seed_chunks(knowledge_postgres, CALLER_A, seeded, [entry])
    with pytest.raises(DBAPIError, match="unique|duplicate"):
        await seed_chunks(knowledge_postgres, CALLER_A, seeded, [entry])
    assert await _count(knowledge_postgres, CALLER_A, "chunks") == ONE_ROW
    await seed_chunks(knowledge_postgres, CALLER_A, seeded, [entry], index_revision=SECOND_REVISION)
    assert await _count(knowledge_postgres, CALLER_A, "chunks") == SECOND_REVISION


async def test_content_tsv_is_generated_and_gin_indexed(
    knowledge_postgres: KnowledgePostgres,
) -> None:
    columns = await _rows(
        knowledge_postgres,
        """
        SELECT is_generated, generation_expression
        FROM information_schema.columns
        WHERE table_schema = 'knowledge' AND table_name = 'chunks' AND column_name = 'content_tsv'
        """,
    )
    assert len(columns) == 1
    assert columns[0][0] == "ALWAYS"
    assert "to_tsvector('simple'" in columns[0][1]
    indexes = await _rows(
        knowledge_postgres,
        "SELECT indexdef FROM pg_indexes WHERE schemaname = 'knowledge' AND tablename = 'chunks'",
    )
    assert any("USING gin (content_tsv)" in definition for (definition,) in indexes)


async def test_task_constraints_reject_inconsistent_rows(
    clean_knowledge: None, knowledge_postgres: KnowledgePostgres
) -> None:
    kb_id = await seed_knowledge_base(knowledge_postgres, CALLER_A)
    with pytest.raises(DBAPIError, match="knowledge_tasks_lease_shape"):
        await _insert_task(knowledge_postgres, CALLER_A, kb_id, status="running", lease_owner=None)
    with pytest.raises(DBAPIError, match="knowledge_tasks_lease_shape"):
        await _insert_task(knowledge_postgres, CALLER_A, kb_id, status="queued", lease_owner="w")
    with pytest.raises(DBAPIError, match="knowledge_tasks_terminal_shape"):
        await _insert_task(
            knowledge_postgres, CALLER_A, kb_id, status="succeeded", lease_owner=None
        )
    assert await _count(knowledge_postgres, CALLER_A, "knowledge_tasks") == 0
