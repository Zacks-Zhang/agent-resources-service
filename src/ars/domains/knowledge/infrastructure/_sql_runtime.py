"""知识库域运行时表（任务、上传会话、检索记录、outbox、幂等副本）的静态 SQL。"""

from __future__ import annotations

from ._sql import SCOPE, columns, placeholders

TASK_FIELDS = (
    "tenant_id",
    "caller_id",
    "kb_id",
    "task_id",
    "kind",
    "document_ids",
    "index_revision",
    "status",
    "request_hash",
    "owner_digest",
    "authz_context_hash",
    "attempt",
    "deadline_at",
    "lease_owner",
    "lease_epoch",
    "fencing_epoch",
    "acquired_at",
    "lease_expires_at",
    "heartbeat_at",
    "started_at",
    "finished_at",
    "progress",
    "result_ref",
    "error_code",
    "created_at",
    "updated_at",
)
UPLOAD_FIELDS = (
    "tenant_id",
    "caller_id",
    "kb_id",
    "document_id",
    "version_id",
    "upload_session_id",
    "title",
    "mime_type",
    "declared_byte_size",
    "declared_digest",
    "object_key",
    "status",
    "expires_at",
    "created_at",
)

INSERT_TASK = f"""
INSERT INTO knowledge.knowledge_tasks ({columns(TASK_FIELDS)})
VALUES (:tenant_id, :caller_id, :kb_id, :task_id, :kind, CAST(:document_ids AS uuid[]),
        :index_revision, :status, :request_hash, :owner_digest, :authz_context_hash, :attempt,
        :deadline_at, :lease_owner, :lease_epoch, :fencing_epoch, :acquired_at, :lease_expires_at,
        :heartbeat_at, :started_at, :finished_at, CAST(:progress AS jsonb), :result_ref,
        :error_code, :created_at, :updated_at)
"""

TASK_BY_ID = f"""
SELECT {columns(TASK_FIELDS)} FROM knowledge.knowledge_tasks
WHERE {SCOPE} AND task_id = :task_id
"""

CLAIM_TASK = f"""
UPDATE knowledge.knowledge_tasks SET
    status = 'running', attempt = attempt + 1, lease_epoch = lease_epoch + 1,
    fencing_epoch = fencing_epoch + 1, lease_owner = :owner, acquired_at = :now,
    lease_expires_at = :now + CAST(:lease_seconds AS integer) * interval '1 second',
    heartbeat_at = :now, started_at = COALESCE(started_at, :now), updated_at = :now
WHERE {SCOPE} AND task_id = :task_id
  AND (status = 'queued' OR (status = 'running' AND lease_expires_at <= :now))
RETURNING {columns(TASK_FIELDS)}
"""

SAVE_TASK = f"""
UPDATE knowledge.knowledge_tasks SET
    status = :status, progress = CAST(:progress AS jsonb), result_ref = :result_ref,
    error_code = :error_code, finished_at = :finished_at, started_at = :started_at,
    updated_at = :updated_at, lease_owner = :lease_owner, lease_epoch = :lease_epoch,
    fencing_epoch = :fencing_epoch, acquired_at = :acquired_at,
    lease_expires_at = :lease_expires_at, heartbeat_at = :heartbeat_at
WHERE {SCOPE} AND task_id = :task_id AND lease_owner = :owner
  AND lease_epoch = :expected_lease_epoch AND fencing_epoch = :expected_fencing_epoch
"""

INSERT_UPLOAD = f"""
INSERT INTO knowledge.upload_sessions ({columns(UPLOAD_FIELDS)})
VALUES ({placeholders(UPLOAD_FIELDS)})
"""

UPLOAD_BY_ID = f"""
SELECT {columns(UPLOAD_FIELDS)} FROM knowledge.upload_sessions
WHERE {SCOPE} AND upload_session_id = :upload_session_id
"""

UPLOAD_FOR_UPDATE = UPLOAD_BY_ID + "FOR UPDATE\n"

COMPLETE_UPLOAD = f"""
UPDATE knowledge.upload_sessions SET status = 'completed'
WHERE {SCOPE} AND upload_session_id = :upload_session_id AND status = 'open'
"""

INSERT_RECORD = """
INSERT INTO knowledge.retrieval_records (
    tenant_id, caller_id, record_id, query_digest, query_length, kb_ids, index_revisions,
    filter, top_k, score_threshold, retrieval_mode, score_kind, hits, provider_id,
    diagnostics, created_at
) VALUES (
    :tenant_id, :caller_id, :record_id, :query_digest, :query_length, CAST(:kb_ids AS uuid[]),
    CAST(:index_revisions AS jsonb), CAST(:filter AS jsonb), :top_k, :score_threshold,
    :retrieval_mode, :score_kind, CAST(:hits AS jsonb), :provider_id,
    CAST(:diagnostics AS jsonb), :created_at
)
"""

INSERT_EVENT = """
INSERT INTO knowledge.knowledge_events (
    domain, tenant_id, caller_id, aggregate_id, aggregate_seq, event_id, event_type, occurred_at,
    schema_version, trace_id, payload_json, payload_hash, published_at
) VALUES (
    :domain, :tenant_id, :caller_id, :aggregate_id,
    (SELECT COALESCE(MAX(aggregate_seq), 0) + 1 FROM knowledge.knowledge_events
     WHERE domain = :domain AND tenant_id = :tenant_id AND caller_id = :caller_id
       AND aggregate_id = :aggregate_id),
    :event_id, :event_type, :occurred_at, :schema_version, :trace_id,
    CAST(:payload_json AS jsonb), :payload_hash, NULL
)
RETURNING aggregate_seq
"""

IDEMPOTENCY_BY_KEY = f"""
SELECT operation, idempotency_key, request_hash, response_status, response_body, created_at,
       principal_digest, document_ids
FROM knowledge.knowledge_idempotency
WHERE {SCOPE} AND operation = :operation AND idempotency_key = :idempotency_key
  AND principal_digest = :principal_digest
"""

INSERT_IDEMPOTENCY = """
INSERT INTO knowledge.knowledge_idempotency (
    tenant_id, caller_id, operation, principal_digest, idempotency_key, request_hash,
    response_status, response_body, document_ids, created_at
) VALUES (
    :tenant_id, :caller_id, :operation, :principal_digest, :idempotency_key,
    :request_hash, :response_status, CAST(:response_body AS jsonb),
    CAST(:document_ids AS uuid[]), clock_timestamp()
)
"""

DELETE_IDEMPOTENCY_FOR_DOCUMENTS = f"""
DELETE FROM knowledge.knowledge_idempotency
WHERE {SCOPE} AND document_ids && CAST(:document_ids AS uuid[])
"""

LOCK_IDEMPOTENCY = """
SELECT pg_advisory_xact_lock(hashtext('knowledge-idempotency'), hashtext(:material))
"""
