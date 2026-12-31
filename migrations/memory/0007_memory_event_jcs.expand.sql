-- S07: memory event payload source/JCS/hash; legacy JSONB rows are preserved and never guessed.
ALTER TABLE memory.memory_events ALTER COLUMN payload_json DROP NOT NULL;
ALTER TABLE memory.memory_events
    ADD COLUMN payload_source text COLLATE "C",
    ADD COLUMN payload_jcs bytea;
ALTER TABLE memory.memory_events ADD CONSTRAINT memory_events_payload_source_size
    CHECK (payload_source IS NULL OR pg_catalog.octet_length(payload_source) <= 1048576);
ALTER TABLE memory.memory_events ADD CONSTRAINT memory_events_payload_jcs_size
    CHECK (payload_jcs IS NULL OR pg_catalog.octet_length(payload_jcs) BETWEEN 1 AND 1048576);
CREATE FUNCTION memory.verify_memory_event_payload()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE v_parsed memory.jcs_value_result; v_bytes bytea;
BEGIN
    IF NEW.payload_source IS NULL OR NEW.payload_jcs IS NULL THEN
        RAISE EXCEPTION 'memory event requires payload_source and payload_jcs' USING ERRCODE = '22023';
    END IF;
    v_parsed := memory.jcs_parse_json_document(NEW.payload_source);
    IF v_parsed.kind <> 'object' THEN
        RAISE EXCEPTION 'memory event payload must be a JSON object' USING ERRCODE = '22023';
    END IF;
    v_bytes := pg_catalog.convert_to(v_parsed.canonical, 'UTF8');
    IF v_bytes <> NEW.payload_jcs THEN
        RAISE EXCEPTION 'memory event payload_jcs is not the database-computed canonical payload'
            USING ERRCODE = '22023';
    END IF;
    IF NEW.payload_hash <> 'sha256:' || pg_catalog.lower(
        pg_catalog.encode(pg_catalog.sha256(v_bytes), 'hex')
    ) THEN
        RAISE EXCEPTION 'memory event payload_hash does not match the canonical payload'
            USING ERRCODE = '22023';
    END IF;
    RETURN NEW;
END $function$;
REVOKE ALL ON FUNCTION memory.verify_memory_event_payload() FROM PUBLIC, memory_app;
CREATE TRIGGER memory_events_payload_verified
BEFORE INSERT ON memory.memory_events
FOR EACH ROW EXECUTE FUNCTION memory.verify_memory_event_payload();
