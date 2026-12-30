"""SQL for immutable task authorization bindings."""

from ._sql import SCOPE, columns, placeholders

BINDING_FIELDS = (
    "tenant_id",
    "caller_id",
    "space_id",
    "task_id",
    "binding_schema_version",
    "owner_digest",
    "actor_context_digest",
    "authz_context_hash",
    "credential_generation_digest",
    "credential_not_after",
    "binding_digest",
    "created_at",
)

INSERT_BINDING = f"""
INSERT INTO memory.memory_task_authorization_bindings ({columns(BINDING_FIELDS)})
VALUES ({placeholders(BINDING_FIELDS)})
"""

SELECT_BINDING = f"""
SELECT {columns(BINDING_FIELDS)} FROM memory.memory_task_authorization_bindings
WHERE {SCOPE} AND task_id = :task_id
"""
