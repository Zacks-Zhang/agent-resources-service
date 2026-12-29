-- S02: caller-scoped reconciliation leases with monotonic epochs and bounded windows.
ALTER TABLE memory.memory_tasks NO FORCE ROW LEVEL SECURITY;
UPDATE memory.memory_tasks SET status = 'succeeded', finished_at = COALESCE(finished_at, clock_timestamp()),
    result_ref = COALESCE(result_ref, 'ars://memory/forget/' || task_id::text), error_code = NULL,
    lease_owner = NULL, acquired_at = NULL, lease_expires_at = NULL, heartbeat_at = NULL
WHERE kind = 'forget' AND external_cleanup = 'confirmed' AND status IN ('queued', 'running');
ALTER TABLE memory.memory_tasks FORCE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_tasks ADD CONSTRAINT memory_tasks_confirmed_terminal CHECK (
    external_cleanup <> 'confirmed' OR status NOT IN ('queued', 'running')
);
CREATE FUNCTION memory.enforce_confirmed_cleanup()
RETURNS trigger LANGUAGE plpgsql SET search_path = '' AS $function$
BEGIN
    IF OLD.external_cleanup = 'confirmed' AND NEW.external_cleanup <> 'confirmed' THEN
        RAISE EXCEPTION 'confirmed external cleanup cannot regress' USING ERRCODE = '23514';
    END IF;
    IF NEW.external_cleanup = 'confirmed' AND NEW.status IN ('queued', 'running') THEN
        NEW.status := 'succeeded'; NEW.finished_at := COALESCE(NEW.finished_at, NEW.updated_at);
        NEW.result_ref := COALESCE(NEW.result_ref, 'ars://memory/forget/' || NEW.task_id::text);
        NEW.error_code := NULL; NEW.lease_owner := NULL; NEW.acquired_at := NULL;
        NEW.lease_expires_at := NULL; NEW.heartbeat_at := NULL;
    END IF;
    RETURN NEW;
END $function$;
REVOKE ALL ON FUNCTION memory.enforce_confirmed_cleanup() FROM PUBLIC;
CREATE TRIGGER memory_tasks_confirmed_monotonic BEFORE UPDATE OF external_cleanup
    ON memory.memory_tasks FOR EACH ROW EXECUTE FUNCTION memory.enforce_confirmed_cleanup();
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
