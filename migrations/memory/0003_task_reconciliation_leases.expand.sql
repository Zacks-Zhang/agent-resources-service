-- S02: caller-scoped reconciliation leases with monotonic epochs and bounded windows.
CREATE TABLE memory.memory_task_reconciliation_leases (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    space_id text COLLATE "C" NOT NULL CHECK (space_id <> ''),
    task_id uuid NOT NULL,
    lease_owner text COLLATE "C" NOT NULL CHECK (lease_owner <> ''),
    lease_epoch bigint NOT NULL CHECK (lease_epoch > 0),
    acquired_at timestamptz NOT NULL,
    lease_expires_at timestamptz NOT NULL,
    heartbeat_at timestamptz NOT NULL,
    deadline_at timestamptz NOT NULL,
    finished_at timestamptz,
    PRIMARY KEY (tenant_id, caller_id, task_id),
    CONSTRAINT memory_task_reconciliation_leases_task_fk
        FOREIGN KEY (tenant_id, caller_id, space_id, task_id)
        REFERENCES memory.memory_tasks (tenant_id, caller_id, space_id, task_id),
    CONSTRAINT memory_task_reconciliation_leases_window CHECK (
        acquired_at < lease_expires_at AND lease_expires_at <= deadline_at
        AND heartbeat_at >= acquired_at AND heartbeat_at <= lease_expires_at
        AND lease_expires_at <= acquired_at + interval '3600 seconds'
        AND (finished_at IS NULL OR (finished_at >= heartbeat_at AND finished_at < lease_expires_at))
    )
);

ALTER TABLE memory.memory_task_reconciliation_leases ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_task_reconciliation_leases FORCE ROW LEVEL SECURITY;
CREATE POLICY caller_scope ON memory.memory_task_reconciliation_leases USING (
    memory.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    memory.caller_scope_matches(tenant_id, caller_id)
);
REVOKE ALL ON memory.memory_task_reconciliation_leases FROM PUBLIC;
REVOKE ALL ON memory.memory_task_reconciliation_leases FROM memory_app;
GRANT SELECT, INSERT, UPDATE ON memory.memory_task_reconciliation_leases TO memory_app;
