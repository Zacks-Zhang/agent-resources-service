"""SQL for immutable task authorization bindings."""

from ._sql import SCOPE, columns, placeholders

# fmt: off
BINDING_FIELDS = ("tenant_id", "caller_id", "space_id", "task_id", "binding_schema_version",
    "owner_digest", "actor_context_digest", "authz_context_hash", "credential_generation_digest",
    "credential_not_after", "binding_digest", "created_at")
# fmt: on

INSERT_BINDING = f"""
INSERT INTO memory.memory_task_authorization_bindings ({columns(BINDING_FIELDS)})
VALUES ({placeholders(BINDING_FIELDS)})
"""

SELECT_BINDING = f"""
SELECT {columns(BINDING_FIELDS)} FROM memory.memory_task_authorization_bindings
WHERE {SCOPE} AND task_id = :task_id
"""

REQUIRE_EXECUTION_BINDING = f"""
WITH locked_space AS MATERIALIZED (
    SELECT space.tenant_id, space.caller_id, space.space_id
    FROM memory.memory_tasks AS candidate JOIN memory.memory_spaces AS space
      ON space.tenant_id = candidate.tenant_id AND space.caller_id = candidate.caller_id
     AND space.space_id = candidate.space_id
    WHERE candidate.tenant_id = :tenant_id AND candidate.caller_id = :caller_id
      AND candidate.task_id = :task_id FOR UPDATE OF space
),
locked_task AS MATERIALIZED (
    UPDATE memory.memory_tasks AS task SET updated_at = task.updated_at
    FROM locked_space AS locked
    WHERE task.tenant_id = locked.tenant_id AND task.caller_id = locked.caller_id
      AND task.space_id = locked.space_id AND task.task_id = :task_id
    RETURNING task.tenant_id, task.caller_id, task.space_id, task.task_id
)
SELECT task.task_id AS target_task_id, {columns(BINDING_FIELDS, "binding.")}
FROM locked_task AS task LEFT JOIN memory.memory_task_authorization_bindings AS binding
  ON binding.tenant_id = task.tenant_id AND binding.caller_id = task.caller_id
 AND binding.task_id = task.task_id
"""
