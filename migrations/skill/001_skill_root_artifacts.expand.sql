-- ARS Skill root artifact persistence v1.
-- Runtime access is caller-scoped by forced RLS and explicit object privileges.
CREATE FUNCTION skill.is_identifier(p_value text) RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = '' AS $function$
    SELECT p_value IS NOT NULL
        AND pg_catalog.length(p_value) BETWEEN 1 AND 256
        AND pg_catalog.strpos(p_value, pg_catalog.chr(10)) = 0
        AND pg_catalog.strpos(p_value, pg_catalog.chr(13)) = 0
        AND (p_value COLLATE "C") ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$';
$function$;
CREATE FUNCTION skill.is_digest(p_value text) RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = '' AS $function$
    SELECT p_value IS NOT NULL
        AND pg_catalog.length(p_value) = 71
        AND (p_value COLLATE "C") ~ '^sha256:[0-9a-f]{64}$';
$function$;
CREATE FUNCTION skill.is_bounded_text(p_value text, p_max integer) RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = '' AS $function$
    SELECT p_value IS NOT NULL
        AND p_max > 0
        AND pg_catalog.length(p_value) BETWEEN 1 AND p_max
        AND (p_value COLLATE "C") !~ '^[[:space:]]*$';
$function$;
CREATE FUNCTION skill.is_trimmed_text(p_value text, p_max integer) RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = '' AS $function$
    SELECT skill.is_bounded_text(p_value, p_max)
        AND (p_value COLLATE "C") !~ '^[[:space:]]|[[:space:]]$';
$function$;
CREATE FUNCTION skill.is_safe_relative_path(p_value text) RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = '' AS $function$
    SELECT p_value IS NOT NULL
        AND pg_catalog.length(p_value) BETWEEN 1 AND 1024
        AND pg_catalog.left(p_value, 1) <> '/'
        AND pg_catalog.strpos(p_value, pg_catalog.chr(92)) = 0
        AND (p_value COLLATE "C") !~ '[[:cntrl:]]'
        AND (p_value COLLATE "C") !~ '[<>:"|?*]'
        AND NOT EXISTS (
            SELECT 1
            FROM pg_catalog.unnest(pg_catalog.string_to_array(p_value, '/')) AS parts(segment)
            WHERE segment IN ('', '.', '..')
                OR pg_catalog.right(segment, 1) = '.'
                OR (segment COLLATE "C") ~ '^[[:space:]]|[[:space:]]$'
        );
$function$;
CREATE FUNCTION skill.is_unique_string_array(p_value jsonb, p_max_items integer, p_max_item integer)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = '' AS $function$
    SELECT p_value IS NOT NULL
        AND p_max_items > 0 AND p_max_item > 0
        AND pg_catalog.jsonb_typeof(p_value) = 'array'
        AND pg_catalog.jsonb_array_length(p_value) <= p_max_items
        AND NOT EXISTS (
            SELECT 1
            FROM pg_catalog.jsonb_array_elements(p_value) AS entries(item)
            WHERE NOT (
                pg_catalog.jsonb_typeof(item) = 'string'
                AND skill.is_bounded_text(item #>> '{}', p_max_item)
            )
        )
        AND pg_catalog.jsonb_array_length(p_value) = (
            SELECT pg_catalog.count(DISTINCT (item #>> '{}'))
            FROM pg_catalog.jsonb_array_elements(p_value) AS entries(item)
        );
$function$;
CREATE FUNCTION skill.is_trace_id(p_value text) RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = '' AS $function$
    SELECT p_value IS NOT NULL
        AND pg_catalog.length(p_value) = 32
        AND (p_value COLLATE "C") ~ '^[0-9a-f]{32}$'
        AND p_value <> pg_catalog.repeat('0', 32);
$function$;
CREATE FUNCTION skill.is_valid_evidence_pair(p_ref text, p_digest text) RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = '' AS $function$
    SELECT (p_ref IS NULL AND p_digest IS NULL)
        OR (skill.is_trimmed_text(p_ref, 2048) AND skill.is_digest(p_digest));
$function$;
CREATE FUNCTION skill.is_current_caller(p_tenant text, p_caller text) RETURNS boolean LANGUAGE sql STABLE PARALLEL SAFE SET search_path = '' AS $function$
    SELECT COALESCE(
        p_tenant IS NOT NULL
        AND p_caller IS NOT NULL
        AND (p_tenant COLLATE "C") = NULLIF(
            pg_catalog.current_setting('app.tenant_id', true), ''
        )
        AND (p_caller COLLATE "C") = NULLIF(
            pg_catalog.current_setting('app.caller_id', true), ''
        ),
        false
    );
$function$;
CREATE TABLE skill.skill_sources (
    tenant_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(tenant_id)),
    caller_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(caller_id)),
    source_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(source_id)),
    kind text COLLATE "C" NOT NULL CHECK (skill.is_identifier(kind)),
    namespace text COLLATE "C" NOT NULL CHECK (skill.is_bounded_text(namespace, 255)),
    allowlist jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (skill.is_unique_string_array(allowlist, 256, 255)),
    enabled boolean NOT NULL DEFAULT true,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, caller_id, source_id)
);
CREATE TABLE skill.skills (
    tenant_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(tenant_id)),
    caller_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(caller_id)),
    skill_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(skill_id)),
    name text COLLATE "C" NOT NULL CHECK (skill.is_bounded_text(name, 255)),
    tags jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (skill.is_unique_string_array(tags, 64, 64)),
    visibility text COLLATE "C" NOT NULL DEFAULT 'private'
        CHECK (visibility IN ('private', 'tenant', 'public')),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, caller_id, skill_id)
);
CREATE TABLE skill.skill_versions (
    tenant_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(tenant_id)),
    caller_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(caller_id)),
    version_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(version_id)),
    skill_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(skill_id)),
    source_id text COLLATE "C" CHECK (source_id IS NULL OR skill.is_identifier(source_id)),
    format_version text COLLATE "C" NOT NULL CHECK (skill.is_identifier(format_version)),
    manifest jsonb NOT NULL CHECK (pg_catalog.jsonb_typeof(manifest) = 'object'),
    entrypoint text COLLATE "C" NOT NULL CHECK (skill.is_safe_relative_path(entrypoint)),
    content_digest text COLLATE "C" NOT NULL CHECK (skill.is_digest(content_digest)),
    source_revision text COLLATE "C" NOT NULL CHECK (skill.is_bounded_text(source_revision, 1024)),
    scan_state text COLLATE "C" NOT NULL CHECK (scan_state IN ('passed', 'failed')),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, caller_id, version_id),
    UNIQUE (tenant_id, caller_id, skill_id, version_id, content_digest),
    FOREIGN KEY (tenant_id, caller_id, skill_id)
        REFERENCES skill.skills (tenant_id, caller_id, skill_id),
    FOREIGN KEY (tenant_id, caller_id, source_id)
        REFERENCES skill.skill_sources (tenant_id, caller_id, source_id)
);
CREATE TABLE skill.skill_files (
    tenant_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(tenant_id)),
    caller_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(caller_id)),
    version_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(version_id)),
    path text COLLATE "C" NOT NULL CHECK (skill.is_safe_relative_path(path)),
    content_digest text COLLATE "C" NOT NULL CHECK (skill.is_digest(content_digest)),
    size_bytes bigint NOT NULL CHECK (size_bytes BETWEEN 0 AND 2147483648),
    role text COLLATE "C" NOT NULL CHECK (role IN ('instructions', 'script', 'reference', 'asset', 'other')),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, caller_id, version_id, path),
    FOREIGN KEY (tenant_id, caller_id, version_id)
        REFERENCES skill.skill_versions (tenant_id, caller_id, version_id)
);
CREATE TABLE skill.skill_scans (
    tenant_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(tenant_id)),
    caller_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(caller_id)),
    scan_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(scan_id)),
    skill_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(skill_id)),
    version_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(version_id)),
    content_digest text COLLATE "C" NOT NULL CHECK (skill.is_digest(content_digest)),
    verdict text COLLATE "C" NOT NULL CHECK (verdict IN ('passed', 'failed', 'rejected')),
    findings jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (skill.is_unique_string_array(findings, 256, 1024)),
    report_digest text COLLATE "C" NOT NULL CHECK (skill.is_digest(report_digest)),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, caller_id, scan_id),
    FOREIGN KEY (tenant_id, caller_id, skill_id, version_id, content_digest)
        REFERENCES skill.skill_versions (tenant_id, caller_id, skill_id, version_id, content_digest)
);
CREATE TABLE skill.skill_root_artifacts (
    content_digest text COLLATE "C" PRIMARY KEY CHECK (skill.is_digest(content_digest)),
    size_bytes bigint NOT NULL CHECK (size_bytes BETWEEN 0 AND 9223372036854775807),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE skill.skill_root_artifact_grants (
    tenant_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(tenant_id)),
    caller_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(caller_id)),
    content_digest text COLLATE "C" NOT NULL CHECK (skill.is_digest(content_digest)),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, caller_id, content_digest),
    FOREIGN KEY (content_digest) REFERENCES skill.skill_root_artifacts (content_digest)
);
CREATE INDEX skill_root_artifact_grants_content_digest_idx ON skill.skill_root_artifact_grants (content_digest);
CREATE TABLE skill.skill_releases (
    tenant_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(tenant_id)),
    caller_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(caller_id)),
    release_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(release_id)),
    skill_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(skill_id)),
    version_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(version_id)),
    content_digest text COLLATE "C" NOT NULL CHECK (skill.is_digest(content_digest)),
    lock_reference text COLLATE "C" NOT NULL CHECK (skill.is_trimmed_text(lock_reference, 2048)),
    state text COLLATE "C" NOT NULL CHECK (state IN (
        'draft', 'resolving', 'scanning', 'verified', 'published', 'deprecated'
    )),
    dependency_closure_ref text COLLATE "C",
    dependency_closure_digest text COLLATE "C",
    scan_id text COLLATE "C" CHECK (scan_id IS NULL OR skill.is_identifier(scan_id)),
    scan_report_ref text COLLATE "C",
    scan_report_digest text COLLATE "C",
    signature_provenance_ref text COLLATE "C",
    signature_provenance_digest text COLLATE "C",
    revocation_index_ref text COLLATE "C",
    revocation_index_digest text COLLATE "C",
    revocation_watermark bigint,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, caller_id, release_id),
    FOREIGN KEY (tenant_id, caller_id, skill_id, version_id, content_digest)
        REFERENCES skill.skill_versions (tenant_id, caller_id, skill_id, version_id, content_digest),
    CHECK (skill.is_valid_evidence_pair(dependency_closure_ref, dependency_closure_digest)),
    CHECK (skill.is_valid_evidence_pair(scan_report_ref, scan_report_digest)),
    CHECK (skill.is_valid_evidence_pair(signature_provenance_ref, signature_provenance_digest)),
    CHECK (state IN ('draft', 'resolving', 'scanning')
            AND dependency_closure_ref IS NULL AND dependency_closure_digest IS NULL
            AND scan_id IS NULL AND scan_report_ref IS NULL AND scan_report_digest IS NULL
            AND signature_provenance_ref IS NULL AND signature_provenance_digest IS NULL
        OR state IN ('verified', 'published', 'deprecated')
            AND dependency_closure_ref IS NOT NULL AND dependency_closure_digest IS NOT NULL
            AND scan_id IS NOT NULL AND scan_report_ref IS NOT NULL AND scan_report_digest IS NOT NULL
            AND signature_provenance_ref IS NOT NULL AND signature_provenance_digest IS NOT NULL),
    CHECK (revocation_index_ref IS NULL AND revocation_index_digest IS NULL AND revocation_watermark IS NULL
        OR skill.is_trimmed_text(revocation_index_ref, 2048) AND skill.is_digest(revocation_index_digest)
            AND revocation_watermark IS NOT NULL AND revocation_watermark > 0)
);
CREATE TABLE skill.skill_events (
    tenant_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(tenant_id)),
    caller_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(caller_id)),
    event_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(event_id)),
    domain text COLLATE "C" NOT NULL CHECK (domain = 'skill'),
    aggregate_id text COLLATE "C" NOT NULL CHECK (skill.is_identifier(aggregate_id)),
    aggregate_seq bigint NOT NULL CHECK (aggregate_seq > 0),
    event_type text COLLATE "C" NOT NULL CHECK (skill.is_identifier(event_type)),
    occurred_at timestamptz NOT NULL,
    schema_version text COLLATE "C" NOT NULL CHECK (skill.is_bounded_text(schema_version, 64)),
    trace_id text COLLATE "C" NOT NULL CHECK (skill.is_trace_id(trace_id)),
    payload_json jsonb NOT NULL CHECK (pg_catalog.jsonb_typeof(payload_json) = 'object'),
    payload_hash text COLLATE "C" NOT NULL CHECK (skill.is_digest(payload_hash)),
    published_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, caller_id, domain, aggregate_id, aggregate_seq),
    UNIQUE (tenant_id, caller_id, event_id)
);
CREATE FUNCTION skill.guard_release() RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $function$
DECLARE
    v_scan skill.skill_scans%ROWTYPE;
BEGIN
    IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'skill releases are append-only'; END IF;
    IF TG_OP = 'UPDATE' THEN
        IF ROW(NEW.tenant_id,NEW.caller_id,NEW.release_id,NEW.skill_id,NEW.version_id,NEW.content_digest,NEW.lock_reference,NEW.created_at) IS DISTINCT FROM ROW(OLD.tenant_id,OLD.caller_id,OLD.release_id,OLD.skill_id,OLD.version_id,OLD.content_digest,OLD.lock_reference,OLD.created_at) THEN
            RAISE EXCEPTION 'release identity is immutable';
        END IF;
        IF NEW.state IS DISTINCT FROM OLD.state AND NOT ((OLD.state || '>' || NEW.state) = ANY (ARRAY['draft>resolving','resolving>scanning','scanning>verified','verified>published','published>deprecated']::text[])) THEN
            RAISE EXCEPTION 'release lifecycle is one-way';
        END IF;
        IF OLD.state IN ('verified', 'published', 'deprecated') AND ROW(OLD.dependency_closure_ref,OLD.dependency_closure_digest,OLD.scan_id,OLD.scan_report_ref,OLD.scan_report_digest,OLD.signature_provenance_ref,OLD.signature_provenance_digest) IS DISTINCT FROM ROW(NEW.dependency_closure_ref,NEW.dependency_closure_digest,NEW.scan_id,NEW.scan_report_ref,NEW.scan_report_digest,NEW.signature_provenance_ref,NEW.signature_provenance_digest) THEN
            RAISE EXCEPTION 'verified release evidence is immutable';
        END IF;
    END IF;
    IF NEW.state IN ('verified', 'published', 'deprecated') AND NEW.scan_id IS NOT NULL THEN
        SELECT * INTO v_scan
        FROM skill.skill_scans
        WHERE tenant_id = NEW.tenant_id COLLATE "C"
            AND caller_id = NEW.caller_id COLLATE "C"
            AND scan_id = NEW.scan_id COLLATE "C";
        IF NOT FOUND OR v_scan.verdict <> 'passed'
            OR (v_scan.skill_id COLLATE "C") <> (NEW.skill_id COLLATE "C") OR (v_scan.version_id COLLATE "C") <> (NEW.version_id COLLATE "C")
            OR (v_scan.content_digest COLLATE "C") <> (NEW.content_digest COLLATE "C") OR (v_scan.report_digest COLLATE "C") <> (NEW.scan_report_digest COLLATE "C") THEN
            RAISE EXCEPTION 'release scan validation failed';
        END IF;
    END IF;
    RETURN NEW;
END
$function$;
CREATE FUNCTION skill.guard_event_update() RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $function$
BEGIN
    IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'skill events are append-only'; END IF;
    IF OLD.published_at IS NOT NULL AND NEW.published_at IS DISTINCT FROM OLD.published_at THEN
        RAISE EXCEPTION 'event publish marker is one-way';
    END IF;
    IF (pg_catalog.to_jsonb(NEW) - 'published_at') IS DISTINCT FROM (pg_catalog.to_jsonb(OLD) - 'published_at') THEN RAISE EXCEPTION 'event content is immutable'; END IF;
    RETURN NEW;
END
$function$;
CREATE TRIGGER guard_release BEFORE INSERT OR UPDATE OR DELETE ON skill.skill_releases FOR EACH ROW EXECUTE FUNCTION skill.guard_release();
CREATE TRIGGER guard_event_update BEFORE UPDATE OR DELETE ON skill.skill_events FOR EACH ROW EXECUTE FUNCTION skill.guard_event_update();
ALTER TABLE skill.skill_sources ENABLE ROW LEVEL SECURITY; ALTER TABLE skill.skill_sources FORCE ROW LEVEL SECURITY;
ALTER TABLE skill.skills ENABLE ROW LEVEL SECURITY; ALTER TABLE skill.skills FORCE ROW LEVEL SECURITY;
ALTER TABLE skill.skill_versions ENABLE ROW LEVEL SECURITY; ALTER TABLE skill.skill_versions FORCE ROW LEVEL SECURITY;
ALTER TABLE skill.skill_files ENABLE ROW LEVEL SECURITY; ALTER TABLE skill.skill_files FORCE ROW LEVEL SECURITY;
ALTER TABLE skill.skill_scans ENABLE ROW LEVEL SECURITY; ALTER TABLE skill.skill_scans FORCE ROW LEVEL SECURITY;
ALTER TABLE skill.skill_root_artifacts ENABLE ROW LEVEL SECURITY; ALTER TABLE skill.skill_root_artifacts FORCE ROW LEVEL SECURITY;
ALTER TABLE skill.skill_root_artifact_grants ENABLE ROW LEVEL SECURITY; ALTER TABLE skill.skill_root_artifact_grants FORCE ROW LEVEL SECURITY;
ALTER TABLE skill.skill_releases ENABLE ROW LEVEL SECURITY; ALTER TABLE skill.skill_releases FORCE ROW LEVEL SECURITY;
ALTER TABLE skill.skill_events ENABLE ROW LEVEL SECURITY; ALTER TABLE skill.skill_events FORCE ROW LEVEL SECURITY;
CREATE POLICY caller_scope ON skill.skill_sources USING (skill.is_current_caller(tenant_id, caller_id)) WITH CHECK (skill.is_current_caller(tenant_id, caller_id));
CREATE POLICY caller_scope ON skill.skills USING (skill.is_current_caller(tenant_id, caller_id)) WITH CHECK (skill.is_current_caller(tenant_id, caller_id));
CREATE POLICY caller_scope ON skill.skill_versions USING (skill.is_current_caller(tenant_id, caller_id)) WITH CHECK (skill.is_current_caller(tenant_id, caller_id));
CREATE POLICY caller_scope ON skill.skill_files USING (skill.is_current_caller(tenant_id, caller_id)) WITH CHECK (skill.is_current_caller(tenant_id, caller_id));
CREATE POLICY caller_scope ON skill.skill_scans USING (skill.is_current_caller(tenant_id, caller_id)) WITH CHECK (skill.is_current_caller(tenant_id, caller_id));
CREATE POLICY caller_scope ON skill.skill_root_artifact_grants USING (skill.is_current_caller(tenant_id, caller_id)) WITH CHECK (skill.is_current_caller(tenant_id, caller_id));
CREATE POLICY caller_scope ON skill.skill_releases USING (skill.is_current_caller(tenant_id, caller_id)) WITH CHECK (skill.is_current_caller(tenant_id, caller_id));
CREATE POLICY caller_scope ON skill.skill_events USING (skill.is_current_caller(tenant_id, caller_id)) WITH CHECK (skill.is_current_caller(tenant_id, caller_id));
CREATE POLICY catalog_app_read ON skill.skill_root_artifacts
    FOR SELECT TO skill_app USING (
        EXISTS (
            SELECT 1 FROM skill.skill_root_artifact_grants AS grant_row
            WHERE grant_row.content_digest = skill_root_artifacts.content_digest
                AND skill.is_current_caller(grant_row.tenant_id, grant_row.caller_id)
        )
    );
CREATE POLICY catalog_migrator_all ON skill.skill_root_artifacts
    FOR ALL TO skill_migrator USING (true) WITH CHECK (true);
REVOKE ALL ON SCHEMA skill FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA skill FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA skill FROM PUBLIC;
GRANT USAGE ON SCHEMA skill TO skill_app;
GRANT SELECT, INSERT, UPDATE ON skill.skill_sources, skill.skills TO skill_app;
GRANT SELECT, INSERT ON skill.skill_versions, skill.skill_files, skill.skill_scans TO skill_app;
GRANT SELECT, INSERT ON skill.skill_root_artifact_grants TO skill_app;
GRANT SELECT ON skill.skill_root_artifacts TO skill_app;
GRANT SELECT, INSERT, UPDATE ON skill.skill_releases TO skill_app;
GRANT SELECT, INSERT ON skill.skill_events TO skill_app;
GRANT UPDATE (published_at) ON skill.skill_events TO skill_app;
GRANT EXECUTE ON FUNCTION skill.is_identifier(text) TO skill_app;
GRANT EXECUTE ON FUNCTION skill.is_digest(text) TO skill_app;
GRANT EXECUTE ON FUNCTION skill.is_bounded_text(text, integer) TO skill_app;
GRANT EXECUTE ON FUNCTION skill.is_trimmed_text(text, integer) TO skill_app;
GRANT EXECUTE ON FUNCTION skill.is_safe_relative_path(text) TO skill_app;
GRANT EXECUTE ON FUNCTION skill.is_unique_string_array(jsonb, integer, integer) TO skill_app;
GRANT EXECUTE ON FUNCTION skill.is_trace_id(text) TO skill_app;
GRANT EXECUTE ON FUNCTION skill.is_valid_evidence_pair(text, text) TO skill_app;
GRANT EXECUTE ON FUNCTION skill.is_current_caller(text, text) TO skill_app;
