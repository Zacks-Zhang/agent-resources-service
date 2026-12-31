-- S05: least-privilege runtime grants, migration history isolation and immutable
-- revision/event rows. Revoke 0001's broad ALL TABLES grant before re-granting the
-- exact per-table/per-column privileges required by the runtime SQL.
REVOKE ALL ON ALL TABLES IN SCHEMA memory FROM memory_app;
REVOKE ALL ON TABLE memory._ars_migration_history FROM memory_app;

GRANT SELECT, INSERT, UPDATE ON memory.memory_spaces TO memory_app;
GRANT SELECT, INSERT ON memory.memory_episodes TO memory_app;
GRANT SELECT, INSERT, UPDATE ON memory.memory_items TO memory_app;
GRANT SELECT, INSERT ON memory.memory_provenance TO memory_app;
GRANT SELECT, INSERT ON memory.memory_revisions TO memory_app;
GRANT UPDATE (state, resolution) ON memory.memory_revisions TO memory_app;
GRANT SELECT, INSERT, UPDATE ON memory.memory_tasks TO memory_app;
GRANT SELECT, INSERT, DELETE ON memory.memory_export_artifacts TO memory_app;
GRANT SELECT, INSERT ON memory.memory_events TO memory_app;
GRANT SELECT, INSERT, DELETE ON memory.memory_idempotency TO memory_app;
GRANT SELECT, INSERT, UPDATE ON memory.memory_task_reconciliation_leases TO memory_app;
GRANT SELECT, INSERT ON memory.memory_task_authorization_bindings TO memory_app;

-- Revisions: only state and resolution may change (supersede/resolve); every other
-- column and DELETE are rejected for runtime, owner and superuser alike.
CREATE FUNCTION memory.reject_revision_mutation()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $function$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'memory revisions are immutable' USING ERRCODE = '55000';
    END IF;
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
        OR NEW.caller_id IS DISTINCT FROM OLD.caller_id
        OR NEW.space_id IS DISTINCT FROM OLD.space_id
        OR NEW.item_id IS DISTINCT FROM OLD.item_id
        OR NEW.revision IS DISTINCT FROM OLD.revision
        OR NEW.parent_revision IS DISTINCT FROM OLD.parent_revision
        OR NEW.change_type IS DISTINCT FROM OLD.change_type
        OR NEW.content IS DISTINCT FROM OLD.content
        OR NEW.valid_from IS DISTINCT FROM OLD.valid_from
        OR NEW.valid_until IS DISTINCT FROM OLD.valid_until
        OR NEW.importance IS DISTINCT FROM OLD.importance
        OR NEW.item_status IS DISTINCT FROM OLD.item_status
        OR NEW.reason IS DISTINCT FROM OLD.reason
        OR NEW.actor_ref IS DISTINCT FROM OLD.actor_ref
        OR NEW.created_at IS DISTINCT FROM OLD.created_at
    THEN
        RAISE EXCEPTION 'memory revisions are immutable' USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END $function$;
REVOKE ALL ON FUNCTION memory.reject_revision_mutation() FROM PUBLIC, memory_app;
CREATE TRIGGER memory_revisions_immutable
BEFORE UPDATE OR DELETE ON memory.memory_revisions
FOR EACH ROW EXECUTE FUNCTION memory.reject_revision_mutation();

-- Events are append-only outbox rows: no UPDATE (including published_at; no relay
-- role exists in this slice) and no DELETE.
CREATE FUNCTION memory.reject_event_mutation()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $function$
BEGIN
    RAISE EXCEPTION 'memory events are immutable' USING ERRCODE = '55000';
END $function$;
REVOKE ALL ON FUNCTION memory.reject_event_mutation() FROM PUBLIC, memory_app;
CREATE TRIGGER memory_events_immutable
BEFORE UPDATE OR DELETE ON memory.memory_events
FOR EACH ROW EXECUTE FUNCTION memory.reject_event_mutation();
