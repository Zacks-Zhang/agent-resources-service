"""知识库域内容表（知识库、索引版本、文档、版本、chunk）的列清单与静态 SQL。"""

from __future__ import annotations

SCOPE = "tenant_id = :tenant_id AND caller_id = :caller_id"

BASE_FIELDS = (
    "tenant_id",
    "caller_id",
    "kb_id",
    "name",
    "provider_id",
    "provider_revision",
    "retrieval_mode",
    "default_top_k",
    "target_index_revision",
    "published_index_revision",
    "status",
    "revision",
    "cleanup_status",
    "tombstoned_at",
    "created_at",
    "updated_at",
)
INDEX_REVISION_FIELDS = (
    "tenant_id",
    "caller_id",
    "kb_id",
    "index_revision",
    "config",
    "config_digest",
    "status",
    "created_at",
    "published_at",
)
DOCUMENT_FIELDS = (
    "tenant_id",
    "caller_id",
    "kb_id",
    "document_id",
    "title",
    "source_kind",
    "current_version",
    "status",
    "revision",
    "cleanup_status",
    "tombstoned_at",
    "created_at",
    "updated_at",
)
VERSION_FIELDS = (
    "tenant_id",
    "caller_id",
    "kb_id",
    "document_id",
    "version_id",
    "version",
    "content_digest",
    "mime_type",
    "byte_size",
    "object_key",
    "acl_user_issuer",
    "acl_user_subject",
    "acl_agent_issuer",
    "acl_agent_id",
    "acl_session_issuer",
    "acl_session_id",
    "acl_session_epoch",
    "parse_status",
    "created_at",
)
CHUNK_FIELDS = (
    "tenant_id",
    "caller_id",
    "kb_id",
    "document_id",
    "version_id",
    "index_revision",
    "chunk_id",
    "ordinal",
    "content",
    "structure_path",
    "start_offset",
    "end_offset",
    "token_count",
    "chunk_digest",
    "embedding_model",
    "created_at",
)


def columns(fields: tuple[str, ...], prefix: str = "") -> str:
    return ", ".join(f"{prefix}{field}" for field in fields)


def placeholders(fields: tuple[str, ...]) -> str:
    return ", ".join(f":{field}" for field in fields)


BASE_BY_ID = f"""
SELECT {columns(BASE_FIELDS)} FROM knowledge.knowledge_bases
WHERE {SCOPE} AND kb_id = :kb_id
"""

BASE_FOR_UPDATE = BASE_BY_ID + "FOR UPDATE\n"

INSERT_BASE = f"""
INSERT INTO knowledge.knowledge_bases ({columns(BASE_FIELDS)}) VALUES ({placeholders(BASE_FIELDS)})
"""

BASES_PAGE = f"""
SELECT {columns(BASE_FIELDS)} FROM knowledge.knowledge_bases
WHERE {SCOPE} AND status = 'active'{{after}}
ORDER BY kb_id
LIMIT CAST(:limit AS integer)
"""

UPDATE_BASE = f"""
UPDATE knowledge.knowledge_bases SET
    name = :name, retrieval_mode = :retrieval_mode, default_top_k = :default_top_k,
    target_index_revision = :target_index_revision,
    published_index_revision = :published_index_revision, status = :status,
    revision = :revision, cleanup_status = :cleanup_status, tombstoned_at = :tombstoned_at,
    updated_at = :updated_at
WHERE {SCOPE} AND kb_id = :kb_id AND revision = :expected_revision
"""

INSERT_INDEX_REVISION = f"""
INSERT INTO knowledge.index_revisions ({columns(INDEX_REVISION_FIELDS)})
VALUES (:tenant_id, :caller_id, :kb_id, :index_revision, CAST(:config AS jsonb),
        :config_digest, :status, :created_at, :published_at)
"""

INDEX_REVISION_BY_ID = f"""
SELECT {columns(INDEX_REVISION_FIELDS)} FROM knowledge.index_revisions
WHERE {SCOPE} AND kb_id = :kb_id AND index_revision = :index_revision
"""

LATEST_INDEX_REVISION = f"""
SELECT {columns(INDEX_REVISION_FIELDS)} FROM knowledge.index_revisions
WHERE {SCOPE} AND kb_id = :kb_id
ORDER BY index_revision DESC
LIMIT 1
"""

INDEX_REVISIONS = f"""
SELECT {columns(INDEX_REVISION_FIELDS)} FROM knowledge.index_revisions
WHERE {SCOPE} AND kb_id = :kb_id
ORDER BY index_revision
"""

UPDATE_INDEX_REVISION_STATUS = f"""
UPDATE knowledge.index_revisions
SET status = :status, published_at = :published_at
WHERE {SCOPE} AND kb_id = :kb_id AND index_revision = :index_revision
"""

INSERT_DOCUMENT = f"""
INSERT INTO knowledge.documents ({columns(DOCUMENT_FIELDS)})
VALUES ({placeholders(DOCUMENT_FIELDS)})
"""

DOCUMENT_BY_ID = f"""
SELECT {columns(DOCUMENT_FIELDS)} FROM knowledge.documents
WHERE {SCOPE} AND document_id = :document_id
"""

DOCUMENT_FOR_UPDATE = DOCUMENT_BY_ID + "FOR UPDATE\n"

DOCUMENTS_PAGE = f"""
SELECT {columns(DOCUMENT_FIELDS)} FROM knowledge.documents
WHERE {SCOPE} AND status = 'active'{{kb}}{{after}}
ORDER BY document_id
LIMIT CAST(:limit AS integer)
"""

DOCUMENTS_ALL_FOR_UPDATE = f"""
SELECT {columns(DOCUMENT_FIELDS)} FROM knowledge.documents
WHERE {SCOPE} AND kb_id = :kb_id
ORDER BY document_id
FOR UPDATE
"""

UPDATE_DOCUMENT = f"""
UPDATE knowledge.documents SET
    title = :title, current_version = :current_version, status = :status, revision = :revision,
    cleanup_status = :cleanup_status, tombstoned_at = :tombstoned_at, updated_at = :updated_at
WHERE {SCOPE} AND document_id = :document_id AND revision = :expected_revision
"""

INSERT_VERSION = f"""
INSERT INTO knowledge.document_versions ({columns(VERSION_FIELDS)})
VALUES ({placeholders(VERSION_FIELDS)})
"""

VERSION_BY_ID = f"""
SELECT {columns(VERSION_FIELDS)} FROM knowledge.document_versions
WHERE {SCOPE} AND version_id = :version_id
"""

VERSIONS_BY_DOCUMENT = f"""
SELECT {columns(VERSION_FIELDS)} FROM knowledge.document_versions
WHERE {SCOPE} AND document_id = :document_id
ORDER BY version
"""

UPDATE_PARSE_STATUS = f"""
UPDATE knowledge.document_versions SET parse_status = :status
WHERE {SCOPE} AND version_id = :version_id
"""

CHUNK_BY_ID = f"""
SELECT {columns(CHUNK_FIELDS)} FROM knowledge.chunks
WHERE {SCOPE} AND chunk_id = :chunk_id
"""

CHUNKS_BY_DOCUMENT = f"""
SELECT {columns(CHUNK_FIELDS)} FROM knowledge.chunks
WHERE {SCOPE} AND document_id = :document_id AND index_revision = :index_revision
ORDER BY ordinal, chunk_id
"""

INSERT_CHUNKS = """
INSERT INTO knowledge.chunks (
    tenant_id, caller_id, kb_id, document_id, version_id, index_revision, chunk_id, ordinal,
    content, structure_path, start_offset, end_offset, token_count, chunk_digest,
    created_at, embedding_model
)
SELECT :tenant_id, :caller_id, *, NULL
FROM unnest(
    CAST(:kb_ids AS uuid[]), CAST(:document_ids AS uuid[]), CAST(:version_ids AS uuid[]),
    CAST(:index_revisions AS bigint[]), CAST(:chunk_ids AS uuid[]), CAST(:ordinals AS integer[]),
    CAST(:contents AS text[]), CAST(:structure_paths AS text[]), CAST(:start_offsets AS integer[]),
    CAST(:end_offsets AS integer[]), CAST(:token_counts AS integer[]),
    CAST(:chunk_digests AS text[]), CAST(:created_ats AS timestamptz[])
)
ON CONFLICT (tenant_id, caller_id, version_id, index_revision, chunk_digest) DO NOTHING
"""

DELETE_CHUNKS_FOR_DOCUMENTS = f"""
DELETE FROM knowledge.chunks
WHERE {SCOPE} AND document_id = ANY(CAST(:document_ids AS uuid[]))
  AND (CAST(:index_revision AS bigint) IS NULL OR index_revision = :index_revision)
"""
