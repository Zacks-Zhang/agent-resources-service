-- S03: immutable, caller-scoped task authorization bindings. Existing tasks are not backfilled.
CREATE TABLE memory.memory_task_authorization_bindings (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    space_id text COLLATE "C" NOT NULL CHECK (space_id <> ''),
    task_id uuid NOT NULL,
    binding_schema_version integer NOT NULL DEFAULT 1 CHECK (binding_schema_version = 1),
    owner_digest text COLLATE "C" NOT NULL CHECK (memory.is_digest(owner_digest)),
    actor_context_digest text COLLATE "C" NOT NULL CHECK (memory.is_digest(actor_context_digest)),
    authz_context_hash text COLLATE "C" NOT NULL CHECK (memory.is_digest(authz_context_hash)),
    credential_generation_digest text COLLATE "C" NOT NULL
        CHECK (memory.is_digest(credential_generation_digest)),
    credential_not_after timestamptz NOT NULL,
    binding_digest text COLLATE "C" NOT NULL CHECK (memory.is_digest(binding_digest)),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, task_id),
    CONSTRAINT memory_task_authorization_bindings_task_fk
        FOREIGN KEY (tenant_id, caller_id, space_id, task_id)
        REFERENCES memory.memory_tasks (tenant_id, caller_id, space_id, task_id)
        ON DELETE CASCADE
);
ALTER TABLE memory.memory_task_authorization_bindings
    ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE POLICY caller_scope ON memory.memory_task_authorization_bindings USING (
    memory.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    memory.caller_scope_matches(tenant_id, caller_id)
);
REVOKE ALL ON memory.memory_task_authorization_bindings FROM PUBLIC, memory_app;
GRANT SELECT, INSERT ON memory.memory_task_authorization_bindings TO memory_app;
CREATE FUNCTION memory.reject_task_authorization_binding_mutation()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $function$
BEGIN
    IF TG_OP = 'DELETE' AND pg_catalog.pg_trigger_depth() > 1 THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'memory task authorization bindings are immutable' USING ERRCODE = '55000';
END $function$;
REVOKE ALL ON FUNCTION memory.reject_task_authorization_binding_mutation() FROM PUBLIC, memory_app;
CREATE TRIGGER memory_task_authorization_bindings_immutable
BEFORE UPDATE OR DELETE ON memory.memory_task_authorization_bindings
FOR EACH ROW EXECUTE FUNCTION memory.reject_task_authorization_binding_mutation();
CREATE FUNCTION memory.require_task_authorization_binding()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $function$
BEGIN
    IF NEW.status = 'running' AND (
        OLD.status <> 'running' OR NEW.lease_owner IS DISTINCT FROM OLD.lease_owner
        OR NEW.lease_epoch <> OLD.lease_epoch
    ) AND NOT EXISTS (
        SELECT 1 FROM memory.memory_task_authorization_bindings AS binding
        WHERE binding.tenant_id = NEW.tenant_id AND binding.caller_id = NEW.caller_id
          AND binding.space_id = NEW.space_id AND binding.task_id = NEW.task_id
    ) THEN RAISE EXCEPTION 'task authorization binding is missing' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $function$;
REVOKE ALL ON FUNCTION memory.require_task_authorization_binding() FROM PUBLIC, memory_app;
CREATE TRIGGER memory_tasks_authorization_binding
BEFORE UPDATE OF status, lease_owner, lease_epoch ON memory.memory_tasks
FOR EACH ROW EXECUTE FUNCTION memory.require_task_authorization_binding();
