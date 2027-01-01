-- ARS MCP refresh task lease (expand).
--
-- Non-terminal refresh tasks hold a bounded lease owned by one worker epoch.
-- Reads converge expired non-terminal rows to failed/refresh_task_lost; writes
-- are fenced by (lease_owner, lease_epoch).
--
-- FORCE RLS hides rows from the table owner without caller settings; relax it
-- only inside this runner transaction so the owner can fail-close every
-- existing non-terminal row, then restore it before commit (precedent: memory
-- 0007 contract).

ALTER TABLE mcp.refresh_tasks
    ADD COLUMN lease_owner text COLLATE "C",
    ADD COLUMN lease_epoch bigint NOT NULL DEFAULT 0 CHECK (lease_epoch >= 0),
    ADD COLUMN lease_expires_at timestamptz;

ALTER TABLE mcp.refresh_tasks NO FORCE ROW LEVEL SECURITY;

UPDATE mcp.refresh_tasks
SET status = 'failed',
    error_code = 'refresh_task_lost',
    updated_at = clock_timestamp()
WHERE status IN ('queued', 'running');

ALTER TABLE mcp.refresh_tasks FORCE ROW LEVEL SECURITY;

ALTER TABLE mcp.refresh_tasks
    ADD CONSTRAINT refresh_tasks_lease_shape CHECK (
        status NOT IN ('queued', 'running')
        OR (
            lease_owner IS NOT NULL
            AND lease_owner <> ''
            AND lease_epoch >= 1
            AND lease_expires_at IS NOT NULL
        )
    );
