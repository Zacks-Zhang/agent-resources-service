-- ARS Skill root artifacts v1 (D01).
--
-- This migration owns the Skill domain's root artifact tables only: skills,
-- sources, immutable versions, version files, scans, releases, content addressed
-- root artifact blobs with their caller scoped grants, and the domain outbox.
--
-- Dependency declarations, dependency sources, locks, lock nodes, lock edges,
-- dependency artifacts, artifact revocations and installations belong to the
-- downstream dependency layer and are NOT created here.
--
-- Revocation is an orthogonal fact set: no table in this migration carries a
-- revoked status column on a Skill, version or release. skill.skill_releases
-- only holds a reference to the revocation fact index; "revoked" is derived by
-- the caller from the independent revocation records.
--
-- All tables are scoped to (tenant_id, caller_id) with FORCED row level
-- security. The runtime role is NOSUPERUSER NOBYPASSRLS and sets
-- app.tenant_id / app.caller_id per transaction.

CREATE FUNCTION skill.is_digest(p_value text)
RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path = '' AS $function$
    SELECT p_value IS NOT NULL AND (p_value COLLATE "C") ~ '^sha256:[0-9a-f]{64}$';
$function$;

CREATE FUNCTION skill.configured_setting(p_name text)
RETURNS text LANGUAGE sql STABLE SET search_path = '' AS $function$
    SELECT CASE
        WHEN pg_catalog.current_setting(p_name, true) = '' THEN NULL
        ELSE pg_catalog.current_setting(p_name, true)
    END;
$function$;

CREATE FUNCTION skill.caller_scope_matches(p_tenant_id text, p_caller_id text)
RETURNS boolean LANGUAGE sql STABLE SET search_path = '' AS $function$
    SELECT p_tenant_id IS NOT NULL
        AND p_caller_id IS NOT NULL
        AND p_tenant_id = skill.configured_setting('app.tenant_id')
        AND p_caller_id = skill.configured_setting('app.caller_id');
$function$;

-- PostgreSQL forbids subqueries in CHECK constraints, so the JSON array shape
-- rules are expressed as an immutable helper the constraints can call.
CREATE FUNCTION skill.is_string_array(p_value jsonb)
RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path = '' AS $function$
    SELECT jsonb_typeof(p_value) = 'array'
        AND NOT EXISTS (
            SELECT 1 FROM jsonb_array_elements(p_value) AS item
            WHERE jsonb_typeof(item.value) <> 'string' OR item.value = '""'::jsonb
        );
$function$;

CREATE TABLE skill.skill_sources (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    source_id text COLLATE "C" NOT NULL CHECK (source_id <> ''),
    kind text COLLATE "C" NOT NULL CHECK (kind <> ''),
    namespace text COLLATE "C" NOT NULL CHECK (namespace <> ''),
    allowlist jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (skill.is_string_array(allowlist)),
    enabled boolean NOT NULL DEFAULT true,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, source_id)
);

CREATE TABLE skill.skills (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    skill_id text COLLATE "C" NOT NULL CHECK (skill_id <> ''),
    name text COLLATE "C" NOT NULL CHECK (name <> ''),
    visibility text COLLATE "C" NOT NULL
        CHECK (visibility IN ('private', 'tenant', 'public')),
    tags jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (skill.is_string_array(tags)),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, skill_id)
);

CREATE TABLE skill.skill_versions (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    skill_id text COLLATE "C" NOT NULL CHECK (skill_id <> ''),
    version_id text COLLATE "C" NOT NULL CHECK (version_id <> ''),
    format_version text COLLATE "C" NOT NULL CHECK (format_version <> ''),
    manifest jsonb NOT NULL CHECK (jsonb_typeof(manifest) = 'object'),
    entrypoint text COLLATE "C" NOT NULL CHECK (entrypoint <> ''),
    content_digest text COLLATE "C" NOT NULL CHECK (skill.is_digest(content_digest)),
    source_revision text COLLATE "C" NOT NULL CHECK (source_revision <> ''),
    source_id text COLLATE "C",
    scan_status text COLLATE "C" NOT NULL
        CHECK (scan_status IN ('passed', 'failed', 'rejected')),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, version_id),
    CONSTRAINT skill_versions_identity UNIQUE (tenant_id, caller_id, skill_id, version_id),
    CONSTRAINT skill_versions_skill_fk FOREIGN KEY (tenant_id, caller_id, skill_id)
        REFERENCES skill.skills (tenant_id, caller_id, skill_id),
    CONSTRAINT skill_versions_source_fk FOREIGN KEY (tenant_id, caller_id, source_id)
        REFERENCES skill.skill_sources (tenant_id, caller_id, source_id)
);

CREATE UNIQUE INDEX skill_versions_content_digest_unique
    ON skill.skill_versions (tenant_id, caller_id, content_digest);
CREATE INDEX skill_versions_skill_idx
    ON skill.skill_versions (tenant_id, caller_id, skill_id, created_at);

CREATE TABLE skill.skill_files (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    version_id text COLLATE "C" NOT NULL CHECK (version_id <> ''),
    path text COLLATE "C" NOT NULL CHECK (path <> ''),
    content_digest text COLLATE "C" NOT NULL CHECK (skill.is_digest(content_digest)),
    size_bytes bigint NOT NULL CHECK (size_bytes >= 0),
    role text COLLATE "C" NOT NULL
        CHECK (role IN ('instructions', 'script', 'reference', 'asset', 'other')),
    PRIMARY KEY (tenant_id, caller_id, version_id, path),
    CONSTRAINT skill_files_version_fk FOREIGN KEY (tenant_id, caller_id, version_id)
        REFERENCES skill.skill_versions (tenant_id, caller_id, version_id)
);

CREATE INDEX skill_files_version_idx
    ON skill.skill_files (tenant_id, caller_id, version_id);

CREATE TABLE skill.skill_scans (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    scan_id text COLLATE "C" NOT NULL CHECK (scan_id <> ''),
    version_id text COLLATE "C" NOT NULL CHECK (version_id <> ''),
    content_digest text COLLATE "C" NOT NULL CHECK (skill.is_digest(content_digest)),
    verdict text COLLATE "C" NOT NULL CHECK (verdict IN ('passed', 'failed', 'rejected')),
    findings jsonb NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(findings) = 'array'),
    scanner_version text COLLATE "C" NOT NULL CHECK (scanner_version <> ''),
    scanned_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, scan_id),
    CONSTRAINT skill_scans_version_fk FOREIGN KEY (tenant_id, caller_id, version_id)
        REFERENCES skill.skill_versions (tenant_id, caller_id, version_id)
);

CREATE INDEX skill_scans_version_idx
    ON skill.skill_scans (tenant_id, caller_id, version_id, scanned_at);

-- Physical root artifact blobs are content addressed and therefore shared
-- between callers. The logical authorization key always carries the caller, so a
-- shared physical copy never grants one caller access to another caller's
-- artifact. Grants are tracked per (tenant_id, caller_id, content_digest).
CREATE TABLE skill.skill_root_artifacts (
    content_digest text COLLATE "C" NOT NULL CHECK (skill.is_digest(content_digest)),
    size_bytes bigint NOT NULL CHECK (size_bytes >= 0),
    storage_ref text COLLATE "C" NOT NULL CHECK (storage_ref <> ''),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (content_digest)
);

CREATE TABLE skill.skill_root_artifact_grants (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    content_digest text COLLATE "C" NOT NULL CHECK (skill.is_digest(content_digest)),
    granted_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, caller_id, content_digest),
    CONSTRAINT skill_root_artifact_grants_artifact_fk
        FOREIGN KEY (content_digest) REFERENCES skill.skill_root_artifacts (content_digest)
);

CREATE TABLE skill.skill_releases (
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    release_id text COLLATE "C" NOT NULL CHECK (release_id <> ''),
    skill_id text COLLATE "C" NOT NULL CHECK (skill_id <> ''),
    version_id text COLLATE "C" NOT NULL CHECK (version_id <> ''),
    lock_reference text COLLATE "C" NOT NULL CHECK (lock_reference <> ''),
    state text COLLATE "C" NOT NULL CHECK (state IN (
        'draft', 'resolving', 'scanning', 'verified', 'published', 'deprecated'
    )),
    dependency_closure_ref text COLLATE "C",
    dependency_closure_digest text COLLATE "C",
    scan_report_ref text COLLATE "C",
    scan_report_digest text COLLATE "C",
    signature_provenance_ref text COLLATE "C",
    signature_provenance_digest text COLLATE "C",
    revocation_index_ref text COLLATE "C",
    revocation_index_digest text COLLATE "C",
    revocation_watermark bigint CHECK (revocation_watermark IS NULL OR revocation_watermark >= 1),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    published_at timestamptz,
    deprecated_at timestamptz,
    PRIMARY KEY (tenant_id, caller_id, release_id),
    CONSTRAINT skill_releases_version_fk FOREIGN KEY (tenant_id, caller_id, skill_id, version_id)
        REFERENCES skill.skill_versions (tenant_id, caller_id, skill_id, version_id),
    CONSTRAINT skill_releases_skill_fk FOREIGN KEY (tenant_id, caller_id, skill_id)
        REFERENCES skill.skills (tenant_id, caller_id, skill_id),
    CONSTRAINT skill_releases_scan_report_fk FOREIGN KEY (tenant_id, caller_id, scan_report_ref)
        REFERENCES skill.skill_scans (tenant_id, caller_id, scan_id),
    CONSTRAINT skill_releases_verified_evidence CHECK (
        (
            state IN ('verified', 'published', 'deprecated')
            AND dependency_closure_ref IS NOT NULL
            AND skill.is_digest(dependency_closure_digest)
            AND scan_report_ref IS NOT NULL
            AND skill.is_digest(scan_report_digest)
            AND signature_provenance_ref IS NOT NULL
            AND skill.is_digest(signature_provenance_digest)
        )
        OR (
            state IN ('draft', 'resolving', 'scanning')
            AND dependency_closure_ref IS NULL
            AND dependency_closure_digest IS NULL
            AND scan_report_ref IS NULL
            AND scan_report_digest IS NULL
            AND signature_provenance_ref IS NULL
            AND signature_provenance_digest IS NULL
        )
    ),
    CONSTRAINT skill_releases_revocation_reference CHECK (
        (revocation_index_ref IS NULL AND revocation_index_digest IS NULL
            AND revocation_watermark IS NULL)
        OR (revocation_index_ref IS NOT NULL AND skill.is_digest(revocation_index_digest)
            AND revocation_watermark IS NOT NULL)
    )
);

CREATE INDEX skill_releases_skill_idx
    ON skill.skill_releases (tenant_id, caller_id, skill_id, created_at);
CREATE INDEX skill_releases_version_idx
    ON skill.skill_releases (tenant_id, caller_id, version_id);

-- A verified release may cite only a passed scan of the same immutable version
-- and root content digest. This binds the reference to the real scan row; it
-- does not create or impersonate D02 dependency/signature fact tables.
CREATE FUNCTION skill.validate_release_scan_report()
RETURNS trigger LANGUAGE plpgsql SET search_path = '' AS $function$
DECLARE
    scan_version_id text;
    scan_content_digest text;
    scan_verdict text;
    version_content_digest text;
BEGIN
    IF NEW.scan_report_ref IS NULL THEN
        RETURN NEW;
    END IF;

    SELECT s.version_id, s.content_digest, s.verdict
      INTO scan_version_id, scan_content_digest, scan_verdict
      FROM skill.skill_scans AS s
     WHERE s.tenant_id = NEW.tenant_id
       AND s.caller_id = NEW.caller_id
       AND s.scan_id = NEW.scan_report_ref;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'release scan report does not exist for caller'
            USING ERRCODE = '23514';
    END IF;

    SELECT v.content_digest
      INTO version_content_digest
      FROM skill.skill_versions AS v
     WHERE v.tenant_id = NEW.tenant_id
       AND v.caller_id = NEW.caller_id
       AND v.skill_id = NEW.skill_id
       AND v.version_id = NEW.version_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'release version does not exist for caller'
            USING ERRCODE = '23514';
    END IF;

    IF scan_version_id <> NEW.version_id THEN
        RAISE EXCEPTION 'release scan report belongs to another version'
            USING ERRCODE = '23514';
    END IF;
    IF scan_content_digest <> version_content_digest THEN
        RAISE EXCEPTION 'release scan report content digest differs from version'
            USING ERRCODE = '23514';
    END IF;
    IF scan_verdict <> 'passed' THEN
        RAISE EXCEPTION 'release scan report did not pass'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$function$;

CREATE TRIGGER skill_releases_scan_report_guard
BEFORE INSERT OR UPDATE OF scan_report_ref, skill_id, version_id
ON skill.skill_releases
FOR EACH ROW EXECUTE FUNCTION skill.validate_release_scan_report();

-- Skill domain outbox. Columns and continuity follow kernel.events domain_events
-- semantics; aggregate_seq is continuous per (domain, tenant, caller,
-- aggregate_id) and the row is written in the same transaction as the state
-- change while the caller holds the aggregate row lock.
CREATE TABLE skill.skill_events (
    domain text COLLATE "C" NOT NULL CHECK (domain = 'skill'),
    tenant_id text COLLATE "C" NOT NULL CHECK (tenant_id <> ''),
    caller_id text COLLATE "C" NOT NULL CHECK (caller_id <> ''),
    aggregate_id text COLLATE "C" NOT NULL CHECK (aggregate_id <> ''),
    aggregate_seq bigint NOT NULL CHECK (aggregate_seq >= 1),
    event_id text COLLATE "C" NOT NULL CHECK (event_id <> ''),
    event_type text COLLATE "C" NOT NULL CHECK (event_type <> ''),
    occurred_at timestamptz NOT NULL,
    schema_version text COLLATE "C" NOT NULL,
    trace_id text COLLATE "C" NOT NULL CHECK (trace_id ~ '^[0-9a-f]{32}$'),
    payload_json jsonb NOT NULL CHECK (jsonb_typeof(payload_json) = 'object'),
    payload_hash text COLLATE "C" NOT NULL CHECK (skill.is_digest(payload_hash)),
    published_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (domain, tenant_id, caller_id, aggregate_id, aggregate_seq),
    CONSTRAINT skill_event_id_unique UNIQUE (tenant_id, caller_id, event_id)
);

ALTER TABLE skill.skill_sources ENABLE ROW LEVEL SECURITY;
ALTER TABLE skill.skill_sources FORCE ROW LEVEL SECURITY;
ALTER TABLE skill.skills ENABLE ROW LEVEL SECURITY;
ALTER TABLE skill.skills FORCE ROW LEVEL SECURITY;
ALTER TABLE skill.skill_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE skill.skill_versions FORCE ROW LEVEL SECURITY;
ALTER TABLE skill.skill_files ENABLE ROW LEVEL SECURITY;
ALTER TABLE skill.skill_files FORCE ROW LEVEL SECURITY;
ALTER TABLE skill.skill_scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE skill.skill_scans FORCE ROW LEVEL SECURITY;
ALTER TABLE skill.skill_releases ENABLE ROW LEVEL SECURITY;
ALTER TABLE skill.skill_releases FORCE ROW LEVEL SECURITY;
ALTER TABLE skill.skill_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE skill.skill_events FORCE ROW LEVEL SECURITY;
ALTER TABLE skill.skill_root_artifact_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE skill.skill_root_artifact_grants FORCE ROW LEVEL SECURITY;

CREATE POLICY caller_scope ON skill.skill_sources USING (
    skill.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    skill.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON skill.skills USING (
    skill.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    skill.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON skill.skill_versions USING (
    skill.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    skill.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON skill.skill_files USING (
    skill.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    skill.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON skill.skill_scans USING (
    skill.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    skill.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON skill.skill_releases USING (
    skill.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    skill.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON skill.skill_events USING (
    skill.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    skill.caller_scope_matches(tenant_id, caller_id)
);
CREATE POLICY caller_scope ON skill.skill_root_artifact_grants USING (
    skill.caller_scope_matches(tenant_id, caller_id)
) WITH CHECK (
    skill.caller_scope_matches(tenant_id, caller_id)
);

-- The physical blob catalogue is content addressed and shared; it exposes only
-- the digest, the size and the storage reference. Reading bytes always goes
-- through the caller scoped grant table first. The migration owner (the
-- independent ingestion identity) owns catalogue writes; skill_app receives
-- SELECT only and never the blanket DML granted to caller-scoped tables.
GRANT SELECT ON skill.skill_root_artifacts TO skill_app;

GRANT USAGE ON SCHEMA skill TO skill_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON skill.skill_sources TO skill_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON skill.skills TO skill_app;
GRANT SELECT, INSERT ON skill.skill_versions TO skill_app;
GRANT SELECT, INSERT ON skill.skill_files TO skill_app;
GRANT SELECT, INSERT ON skill.skill_scans TO skill_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON skill.skill_releases TO skill_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON skill.skill_events TO skill_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON skill.skill_root_artifact_grants TO skill_app;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA skill TO skill_app;
