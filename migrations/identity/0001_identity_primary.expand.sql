-- ARS identity primary v1.
--
-- Runtime access is through the explicitly granted SECURITY DEFINER functions only.
-- T1001 means identity authorization rejected; T1002 means an illegal identity
-- mutation or operation conflict. Error messages intentionally contain no facts.
--
-- A signing-key rotation is a new (issuer, key_id) row with unchanged policy.
-- retire_signing_key moves an existing key to RETIRING without advancing the fence.
-- Session epoch rotation advances the fence because it transfers task ownership.
-- Delegation verification-key rotation keeps stable grant fields and the owner.
CREATE FUNCTION identity.canonical_scopes(p_scopes text[])
RETURNS text[] LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = '' AS $function$
    SELECT CASE
        WHEN p_scopes IS NULL THEN NULL
        ELSE ARRAY(
            SELECT item
            FROM pg_catalog.unnest(p_scopes) AS scopes(item)
            WHERE item IS NOT NULL
            GROUP BY item
            ORDER BY item COLLATE "C"
        )
    END;
$function$;

CREATE FUNCTION identity.is_valid_normalized_text(p_value text, p_max_length integer)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = '' AS $function$
    SELECT p_value IS NOT NULL
        AND pg_catalog.length(p_value) BETWEEN 1 AND p_max_length
        AND (p_value COLLATE "C") = pg_catalog.btrim(
            p_value COLLATE "C",
            E'\u0009\u000A\u000B\u000C\u000D\u001C\u001D\u001E\u001F\u0020\u0085\u00A0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200A\u2028\u2029\u202F\u205F\u3000'
        );
$function$;

CREATE FUNCTION identity.is_valid_scope_item(p_value text)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = '' AS $function$
    SELECT identity.is_valid_normalized_text(p_value, 512);
$function$;

CREATE FUNCTION identity.is_scope_identifier(p_value text, p_max_length integer)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = '' AS $function$
    SELECT identity.is_valid_normalized_text(p_value, p_max_length);
$function$;

CREATE FUNCTION identity.are_valid_scopes(p_scopes text[])
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = '' AS $function$
    SELECT p_scopes IS NOT NULL
        AND pg_catalog.cardinality(p_scopes) > 0
        AND p_scopes = identity.canonical_scopes(p_scopes)
        AND NOT EXISTS (
            SELECT 1
            FROM pg_catalog.unnest(p_scopes) AS scopes(item)
            WHERE NOT identity.is_valid_scope_item(item)
        );
$function$;

CREATE FUNCTION identity.are_valid_scope_values(p_values text[])
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = '' AS $function$
    SELECT p_values IS NOT NULL
        AND p_values = identity.canonical_scopes(p_values)
        AND NOT EXISTS (
            SELECT 1
            FROM pg_catalog.unnest(p_values) AS scope_values(item)
            WHERE NOT identity.is_valid_scope_item(item)
        );
$function$;

CREATE FUNCTION identity.is_digest(p_value text)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = '' AS $function$
    SELECT p_value IS NOT NULL AND (p_value COLLATE "C") ~ '^sha256:[0-9a-f]{64}$';
$function$;

CREATE FUNCTION identity.change_digest(p_change jsonb)
RETURNS text LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE SET search_path = '' AS $function$
    SELECT 'sha256:' || pg_catalog.lower(pg_catalog.encode(
        pg_catalog.sha256(pg_catalog.convert_to(
            'identity-change/v1' || p_change::text,
            'UTF8'
        )),
        'hex'
    ));
$function$;

CREATE FUNCTION identity.is_public_key_material(p_value text)
RETURNS boolean LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE SET search_path = '' AS $function$
DECLARE
    v_document jsonb;
    v_keys text[];
BEGIN
    IF p_value IS NULL
        OR pg_catalog.length(p_value) NOT BETWEEN 32 AND 32768
        OR p_value ~* E'PRIVATE[\\s]+KEY'
        OR (p_value COLLATE "C")
            ~ E'^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$'
    THEN
        RETURN false;
    END IF;
    BEGIN
        v_document := p_value::jsonb;
    EXCEPTION WHEN invalid_text_representation THEN
        RETURN false;
    END;
    IF jsonb_typeof(v_document) <> 'object' THEN
        RETURN false;
    END IF;
    SELECT pg_catalog.array_agg(key_name ORDER BY key_name COLLATE "C") INTO v_keys
    FROM pg_catalog.jsonb_object_keys(v_document) AS keys(key_name);
    RETURN v_keys = ARRAY['crv', 'kty', 'x']
        AND (v_document ->> 'crv') = 'Ed25519'
        AND (v_document ->> 'kty') = 'OKP'
        AND jsonb_typeof(v_document -> 'x') = 'string'
        AND (v_document ->> 'x') ~ '^[A-Za-z0-9_-]{43}$';
END
$function$;

CREATE FUNCTION identity.assert_scope(p_tenant_id text, p_caller_id text)
RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $function$
DECLARE
    v_tenant_id text;
    v_caller_id text;
BEGIN
    v_tenant_id := nullif(pg_catalog.current_setting('app.tenant_id', true), '');
    v_caller_id := nullif(pg_catalog.current_setting('app.caller_id', true), '');
    IF v_tenant_id IS NULL
        OR v_caller_id IS NULL
        OR (v_tenant_id COLLATE "C") IS DISTINCT FROM (p_tenant_id COLLATE "C")
        OR (v_caller_id COLLATE "C") IS DISTINCT FROM (p_caller_id COLLATE "C")
    THEN
        RAISE EXCEPTION 'identity authorization rejected' USING ERRCODE = 'T1001';
    END IF;
END
$function$;

CREATE TABLE identity.caller_clients (
    tenant_id text COLLATE "C" NOT NULL CHECK (
        tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    caller_id text COLLATE "C" NOT NULL CHECK (
        caller_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    client_id text COLLATE "C" NOT NULL CHECK (
        identity.is_scope_identifier(client_id, 255)
    ),
    scopes text[] COLLATE "C" NOT NULL CHECK (identity.are_valid_scopes(scopes)),
    scope_digest text COLLATE "C" NOT NULL CHECK (identity.is_digest(scope_digest)),
    state text COLLATE "C" NOT NULL DEFAULT 'ACTIVE' CHECK (state IN ('ACTIVE', 'REVOKED')),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    revocation_revision bigint NOT NULL DEFAULT 0 CHECK (revocation_revision >= 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, caller_id, client_id),
    CHECK (
        state = 'REVOKED' AND revocation_revision > 0 AND revoked_at IS NOT NULL
        OR state <> 'REVOKED' AND revocation_revision = 0 AND revoked_at IS NULL
    )
);

CREATE TABLE identity.caller_actor_issuer_scopes (
    tenant_id text COLLATE "C" NOT NULL,
    caller_id text COLLATE "C" NOT NULL,
    issuer text COLLATE "C" NOT NULL CHECK (identity.is_scope_identifier(issuer, 512)),
    scopes text[] COLLATE "C" NOT NULL CHECK (identity.are_valid_scopes(scopes)),
    scope_digest text COLLATE "C" NOT NULL CHECK (identity.is_digest(scope_digest)),
    state text COLLATE "C" NOT NULL DEFAULT 'ACTIVE' CHECK (state IN ('ACTIVE', 'REVOKED')),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    revocation_revision bigint NOT NULL DEFAULT 0 CHECK (revocation_revision >= 0),
    not_before timestamptz NOT NULL,
    not_after timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, caller_id, issuer),
    UNIQUE (tenant_id, caller_id, issuer, revision),
    CHECK (not_after IS NULL OR not_after > not_before),
    CHECK (
        state = 'REVOKED' AND revocation_revision > 0 AND revoked_at IS NOT NULL
        OR state <> 'REVOKED' AND revocation_revision = 0 AND revoked_at IS NULL
    )
);

CREATE TABLE identity.caller_actor_signing_keys (
    tenant_id text COLLATE "C" NOT NULL,
    caller_id text COLLATE "C" NOT NULL,
    issuer text COLLATE "C" NOT NULL,
    key_id text COLLATE "C" NOT NULL CHECK (identity.is_scope_identifier(key_id, 255)),
    public_key text COLLATE "C" NOT NULL CHECK (
        identity.is_public_key_material(public_key)
    ),
    key_fingerprint text COLLATE "C" NOT NULL CHECK (identity.is_digest(key_fingerprint)),
    alg text COLLATE "C" NOT NULL CHECK (alg = 'EdDSA'),
    allowed_client_ids text[] COLLATE "C" NOT NULL CHECK (
        identity.are_valid_scope_values(allowed_client_ids)
    ),
    allowed_audiences text[] COLLATE "C" NOT NULL CHECK (
        identity.are_valid_scope_values(allowed_audiences)
    ),
    allowed_workspaces text[] COLLATE "C" NOT NULL CHECK (
        identity.are_valid_scope_values(allowed_workspaces)
    ),
    allowed_end_user_issuers text[] COLLATE "C" NOT NULL CHECK (
        identity.are_valid_scope_values(allowed_end_user_issuers)
    ),
    allowed_agent_ids text[] COLLATE "C" NOT NULL CHECK (
        identity.are_valid_scope_values(allowed_agent_ids)
    ),
    allowed_agent_scopes text[] COLLATE "C" NOT NULL CHECK (
        identity.are_valid_scope_values(allowed_agent_scopes)
    ),
    allowed_session_issuers text[] COLLATE "C" NOT NULL CHECK (
        identity.are_valid_scope_values(allowed_session_issuers)
    ),
    session_mode text COLLATE "C" NOT NULL CHECK (
        session_mode IN ('SERVER_MANAGED', 'CALLER_ASSERTED')
    ),
    state text COLLATE "C" NOT NULL DEFAULT 'ACTIVE' CHECK (
        state IN ('ACTIVE', 'RETIRING', 'REVOKED')
    ),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    revocation_revision bigint NOT NULL DEFAULT 0 CHECK (revocation_revision >= 0),
    not_before timestamptz NOT NULL,
    not_after timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, caller_id, issuer, key_id),
    UNIQUE (tenant_id, caller_id, issuer, key_fingerprint),
    FOREIGN KEY (tenant_id, caller_id, issuer)
        REFERENCES identity.caller_actor_issuer_scopes (tenant_id, caller_id, issuer),
    CHECK (not_after IS NULL OR not_after > not_before),
    CHECK (
        session_mode = 'CALLER_ASSERTED' AND pg_catalog.cardinality(allowed_session_issuers) > 0
        OR session_mode = 'SERVER_MANAGED' AND pg_catalog.cardinality(allowed_session_issuers) = 0
    ),
    CHECK (
        state = 'REVOKED' AND revocation_revision > 0 AND revoked_at IS NOT NULL
        OR state <> 'REVOKED' AND revocation_revision = 0 AND revoked_at IS NULL
    )
);

CREATE TABLE identity.caller_actor_sessions (
    tenant_id text COLLATE "C" NOT NULL,
    caller_id text COLLATE "C" NOT NULL,
    session_issuer text COLLATE "C" NOT NULL CHECK (
        identity.is_scope_identifier(session_issuer, 512)
    ),
    session_id text COLLATE "C" NOT NULL CHECK (
        identity.is_scope_identifier(session_id, 255)
    ),
    session_epoch text COLLATE "C" NOT NULL CHECK (
        identity.is_scope_identifier(session_epoch, 255)
    ),
    client_id text COLLATE "C" NOT NULL,
    signing_key_issuer text COLLATE "C" NOT NULL,
    signing_key_id text COLLATE "C" NOT NULL,
    state text COLLATE "C" NOT NULL DEFAULT 'ACTIVE' CHECK (
        state IN ('ACTIVE', 'RETIRING', 'REVOKED')
    ),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    revocation_revision bigint NOT NULL DEFAULT 0 CHECK (revocation_revision >= 0),
    not_before timestamptz NOT NULL,
    not_after timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, caller_id, session_issuer, session_id),
    FOREIGN KEY (tenant_id, caller_id, client_id)
        REFERENCES identity.caller_clients (tenant_id, caller_id, client_id),
    FOREIGN KEY (tenant_id, caller_id, signing_key_issuer, signing_key_id)
        REFERENCES identity.caller_actor_signing_keys (tenant_id, caller_id, issuer, key_id),
    CHECK (not_after IS NULL OR not_after > not_before),
    CHECK (
        state = 'REVOKED' AND revocation_revision > 0 AND revoked_at IS NOT NULL
        OR state <> 'REVOKED' AND revocation_revision = 0 AND revoked_at IS NULL
    )
);

CREATE TABLE identity.caller_delegations (
    tenant_id text COLLATE "C" NOT NULL,
    caller_id text COLLATE "C" NOT NULL,
    grant_ref text COLLATE "C" NOT NULL CHECK (identity.is_scope_identifier(grant_ref, 255)),
    issuer text COLLATE "C" NOT NULL CHECK (identity.is_scope_identifier(issuer, 512)),
    subject text COLLATE "C" NOT NULL CHECK (identity.is_scope_identifier(subject, 512)),
    audience text COLLATE "C" NOT NULL CHECK (identity.is_scope_identifier(audience, 512)),
    client_id text COLLATE "C" NOT NULL,
    scopes text[] COLLATE "C" NOT NULL CHECK (identity.are_valid_scopes(scopes)),
    scope_digest text COLLATE "C" NOT NULL CHECK (identity.is_digest(scope_digest)),
    delegation_key_issuer text COLLATE "C" NOT NULL,
    delegation_key_id text COLLATE "C" NOT NULL,
    delegation_key_fingerprint text COLLATE "C" NOT NULL CHECK (
        identity.is_digest(delegation_key_fingerprint)
    ),
    state text COLLATE "C" NOT NULL DEFAULT 'ACTIVE' CHECK (
        state IN ('ACTIVE', 'RETIRING', 'REVOKED')
    ),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    revocation_revision bigint NOT NULL DEFAULT 0 CHECK (revocation_revision >= 0),
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, caller_id, grant_ref),
    FOREIGN KEY (tenant_id, caller_id, client_id)
        REFERENCES identity.caller_clients (tenant_id, caller_id, client_id),
    FOREIGN KEY (tenant_id, caller_id, issuer)
        REFERENCES identity.caller_actor_issuer_scopes (tenant_id, caller_id, issuer),
    FOREIGN KEY (tenant_id, caller_id, delegation_key_issuer, delegation_key_id)
        REFERENCES identity.caller_actor_signing_keys (tenant_id, caller_id, issuer, key_id),
    CHECK (issuer = delegation_key_issuer),
    CHECK (
        state = 'REVOKED' AND revocation_revision > 0 AND revoked_at IS NOT NULL
        OR state <> 'REVOKED' AND revocation_revision = 0 AND revoked_at IS NULL
    )
);

CREATE TABLE identity.caller_task_authorization_fences (
    tenant_id text COLLATE "C" NOT NULL,
    caller_id text COLLATE "C" NOT NULL,
    fence_epoch bigint NOT NULL DEFAULT 1 CHECK (fence_epoch > 0),
    last_revocation_id uuid,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, caller_id)
);

CREATE TABLE identity.caller_revocations (
    revocation_id uuid NOT NULL DEFAULT pg_catalog.gen_random_uuid(),
    tenant_id text COLLATE "C" NOT NULL,
    caller_id text COLLATE "C" NOT NULL,
    subject_kind text COLLATE "C" NOT NULL CHECK (subject_kind IN (
        'CALLER_CLIENT', 'ISSUER_SCOPE', 'SIGNING_KEY', 'SESSION', 'DELEGATION'
    )),
    subject_issuer text COLLATE "C" NOT NULL CHECK (
        identity.is_scope_identifier(subject_issuer, 512)
    ),
    subject_id text COLLATE "C" NOT NULL CHECK (
        identity.is_scope_identifier(subject_id, 320)
    ),
    session_id text COLLATE "C" CHECK (
        session_id IS NULL OR identity.is_scope_identifier(session_id, 255)
    ),
    session_epoch text COLLATE "C" CHECK (
        session_epoch IS NULL OR identity.is_scope_identifier(session_epoch, 255)
    ),
    fact_revision bigint NOT NULL CHECK (fact_revision > 0),
    fence_epoch bigint NOT NULL CHECK (fence_epoch > 0),
    reason_code text COLLATE "C" NOT NULL CHECK (reason_code IN (
        'CLIENT_DISABLED', 'ISSUER_SCOPE_REMOVED', 'KEY_COMPROMISE', 'KEY_RETIRED',
        'SESSION_REVOKED', 'SESSION_ROTATED', 'DELEGATION_REVOKED', 'ADMIN_REVOKE'
    )),
    evidence_digest text COLLATE "C" NOT NULL CHECK (identity.is_digest(evidence_digest)),
    revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (revocation_id),
    UNIQUE (tenant_id, caller_id, revocation_id),
    CHECK (
        reason_code = 'SESSION_ROTATED'
            AND subject_kind = 'SESSION'
            AND session_id IS NOT NULL
            AND session_epoch IS NOT NULL
            AND subject_id = session_id
        OR reason_code <> 'SESSION_ROTATED'
            AND session_id IS NULL
            AND session_epoch IS NULL
    ),
    FOREIGN KEY (tenant_id, caller_id)
        REFERENCES identity.caller_task_authorization_fences (tenant_id, caller_id)
);

CREATE UNIQUE INDEX caller_revocations_non_rotation_unique
    ON identity.caller_revocations (
        tenant_id, caller_id, subject_kind, subject_issuer, subject_id
    )
    WHERE reason_code <> 'SESSION_ROTATED';

CREATE UNIQUE INDEX caller_revocations_rotation_unique
    ON identity.caller_revocations (
        tenant_id, caller_id, subject_kind, subject_issuer, session_id, session_epoch
    )
    WHERE reason_code = 'SESSION_ROTATED';

CREATE TABLE identity.identity_security_audit (
    audit_id uuid NOT NULL DEFAULT pg_catalog.gen_random_uuid(),
    tenant_id text COLLATE "C" NOT NULL,
    caller_id text COLLATE "C" NOT NULL,
    operation_id uuid NOT NULL,
    event_kind text COLLATE "C" NOT NULL CHECK (event_kind IN (
        'FACT_REGISTERED', 'ISSUER_SCOPE_ROTATED', 'KEY_RETIRING',
        'DELEGATION_KEY_ROTATED', 'SESSION_ROTATED', 'FACT_REVOKED'
    )),
    subject_kind text COLLATE "C" NOT NULL CHECK (subject_kind IN (
        'CALLER_CLIENT', 'ISSUER_SCOPE', 'SIGNING_KEY', 'SESSION', 'DELEGATION'
    )),
    subject_issuer text COLLATE "C" NOT NULL CHECK (
        identity.is_scope_identifier(subject_issuer, 512)
    ),
    subject_id text COLLATE "C" NOT NULL CHECK (
        identity.is_scope_identifier(subject_id, 320)
    ),
    previous_revision bigint NOT NULL CHECK (previous_revision >= 0),
    new_revision bigint NOT NULL CHECK (new_revision > previous_revision),
    fence_epoch bigint NOT NULL CHECK (fence_epoch > 0),
    change_digest text COLLATE "C" NOT NULL CHECK (identity.is_digest(change_digest)),
    evidence_digest text COLLATE "C" NOT NULL CHECK (identity.is_digest(evidence_digest)),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (audit_id),
    UNIQUE (tenant_id, caller_id, operation_id),
    FOREIGN KEY (tenant_id, caller_id)
        REFERENCES identity.caller_task_authorization_fences (tenant_id, caller_id)
);

ALTER TABLE identity.caller_task_authorization_fences
    ADD CONSTRAINT caller_task_authorization_fences_last_revocation_fk
    FOREIGN KEY (tenant_id, caller_id, last_revocation_id)
    REFERENCES identity.caller_revocations (tenant_id, caller_id, revocation_id);

ALTER TABLE identity.caller_clients ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity.caller_clients FORCE ROW LEVEL SECURITY;
ALTER TABLE identity.caller_actor_issuer_scopes ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity.caller_actor_issuer_scopes FORCE ROW LEVEL SECURITY;
ALTER TABLE identity.caller_actor_signing_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity.caller_actor_signing_keys FORCE ROW LEVEL SECURITY;
ALTER TABLE identity.caller_actor_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity.caller_actor_sessions FORCE ROW LEVEL SECURITY;
ALTER TABLE identity.caller_delegations ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity.caller_delegations FORCE ROW LEVEL SECURITY;
ALTER TABLE identity.caller_task_authorization_fences ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity.caller_task_authorization_fences FORCE ROW LEVEL SECURITY;
ALTER TABLE identity.caller_revocations ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity.caller_revocations FORCE ROW LEVEL SECURITY;
ALTER TABLE identity.identity_security_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity.identity_security_audit FORCE ROW LEVEL SECURITY;

CREATE POLICY caller_scope ON identity.caller_clients USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')
    AND caller_id = nullif(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')
    AND caller_id = nullif(current_setting('app.caller_id', true), '')
);
CREATE POLICY caller_scope ON identity.caller_actor_issuer_scopes USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')
    AND caller_id = nullif(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')
    AND caller_id = nullif(current_setting('app.caller_id', true), '')
);
CREATE POLICY caller_scope ON identity.caller_actor_signing_keys USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')
    AND caller_id = nullif(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')
    AND caller_id = nullif(current_setting('app.caller_id', true), '')
);
CREATE POLICY caller_scope ON identity.caller_actor_sessions USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')
    AND caller_id = nullif(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')
    AND caller_id = nullif(current_setting('app.caller_id', true), '')
);
CREATE POLICY caller_scope ON identity.caller_delegations USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')
    AND caller_id = nullif(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')
    AND caller_id = nullif(current_setting('app.caller_id', true), '')
);
CREATE POLICY caller_scope ON identity.caller_task_authorization_fences USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')
    AND caller_id = nullif(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')
    AND caller_id = nullif(current_setting('app.caller_id', true), '')
);
CREATE POLICY caller_scope ON identity.caller_revocations USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')
    AND caller_id = nullif(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')
    AND caller_id = nullif(current_setting('app.caller_id', true), '')
);
CREATE POLICY caller_scope ON identity.identity_security_audit USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')
    AND caller_id = nullif(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')
    AND caller_id = nullif(current_setting('app.caller_id', true), '')
);

CREATE FUNCTION identity.replayed_revision(
    p_tenant_id text,
    p_caller_id text,
    p_operation_id uuid,
    p_event_kind text,
    p_subject_kind text,
    p_subject_issuer text,
    p_subject_id text,
    p_change_digest text
) RETURNS bigint LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $function$
DECLARE
    v_event identity.identity_security_audit%ROWTYPE;
BEGIN
    SELECT * INTO v_event
    FROM identity.identity_security_audit
    WHERE tenant_id = p_tenant_id COLLATE "C"
        AND caller_id = p_caller_id COLLATE "C"
        AND operation_id = p_operation_id;
    IF FOUND THEN
        IF (v_event.event_kind COLLATE "C") <> (p_event_kind COLLATE "C")
            OR (v_event.subject_kind COLLATE "C") <> (p_subject_kind COLLATE "C")
            OR (v_event.subject_issuer COLLATE "C") <> (p_subject_issuer COLLATE "C")
            OR (v_event.subject_id COLLATE "C") <> (p_subject_id COLLATE "C")
            OR (v_event.change_digest COLLATE "C") <> (p_change_digest COLLATE "C")
        THEN
            RAISE EXCEPTION 'identity operation conflict' USING ERRCODE = 'T1002';
        END IF;
        RETURN v_event.new_revision;
    END IF;
    RETURN NULL;
END
$function$;

CREATE FUNCTION identity.append_audit(
    p_tenant_id text,
    p_caller_id text,
    p_operation_id uuid,
    p_event_kind text,
    p_subject_kind text,
    p_subject_issuer text,
    p_subject_id text,
    p_previous_revision bigint,
    p_new_revision bigint,
    p_fence_epoch bigint,
    p_change_digest text,
    p_evidence_digest text
) RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $function$
BEGIN
    INSERT INTO identity.identity_security_audit (
        tenant_id, caller_id, operation_id, event_kind, subject_kind, subject_issuer,
        subject_id, previous_revision, new_revision, fence_epoch, change_digest,
        evidence_digest
    ) VALUES (
        p_tenant_id, p_caller_id, p_operation_id, p_event_kind, p_subject_kind,
        p_subject_issuer, p_subject_id, p_previous_revision, p_new_revision,
        p_fence_epoch, p_change_digest, p_evidence_digest
    );
END
$function$;

CREATE FUNCTION identity.ensure_fence(p_tenant_id text, p_caller_id text)
RETURNS identity.caller_task_authorization_fences
LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $function$
DECLARE
    v_fence identity.caller_task_authorization_fences%ROWTYPE;
BEGIN
    INSERT INTO identity.caller_task_authorization_fences (tenant_id, caller_id)
    VALUES (p_tenant_id, p_caller_id)
    ON CONFLICT (tenant_id, caller_id) DO NOTHING;
    SELECT * INTO v_fence
    FROM identity.caller_task_authorization_fences
    WHERE tenant_id = p_tenant_id COLLATE "C"
        AND caller_id = p_caller_id COLLATE "C";
    IF NOT FOUND THEN
        RAISE EXCEPTION 'identity authorization rejected' USING ERRCODE = 'T1001';
    END IF;
    RETURN v_fence;
END
$function$;

CREATE FUNCTION identity.lock_caller_fence(p_tenant_id text, p_caller_id text)
RETURNS identity.caller_task_authorization_fences
LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $function$
DECLARE
    v_fence identity.caller_task_authorization_fences%ROWTYPE;
BEGIN
    PERFORM identity.ensure_fence(p_tenant_id, p_caller_id);
    SELECT * INTO v_fence
    FROM identity.caller_task_authorization_fences
    WHERE tenant_id = p_tenant_id COLLATE "C"
        AND caller_id = p_caller_id COLLATE "C"
    FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'identity authorization rejected' USING ERRCODE = 'T1001';
    END IF;
    RETURN v_fence;
END
$function$;

CREATE FUNCTION identity.register_client(
    p_tenant_id text,
    p_caller_id text,
    p_client_id text,
    p_scopes text[],
    p_scope_digest text,
    p_operation_id uuid,
    p_evidence_digest text
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
    v_replay bigint;
    v_fence identity.caller_task_authorization_fences%ROWTYPE;
    v_change_digest text;
BEGIN
    PERFORM identity.assert_scope(p_tenant_id, p_caller_id);
    v_fence := identity.lock_caller_fence(p_tenant_id, p_caller_id);
    v_change_digest := identity.change_digest(pg_catalog.jsonb_build_object(
        'operation', 'register_client',
        'tenant_id', p_tenant_id,
        'caller_id', p_caller_id,
        'client_id', p_client_id,
        'scopes', identity.canonical_scopes(p_scopes),
        'scope_digest', p_scope_digest,
        'evidence_digest', p_evidence_digest
    ));
    v_replay := identity.replayed_revision(
        p_tenant_id, p_caller_id, p_operation_id, 'FACT_REGISTERED',
        'CALLER_CLIENT', p_client_id, p_client_id, v_change_digest
    );
    IF v_replay IS NOT NULL THEN RETURN v_replay; END IF;
    IF NOT identity.are_valid_scopes(p_scopes) OR NOT identity.is_digest(p_scope_digest)
        OR NOT identity.is_digest(p_evidence_digest)
    THEN
        RAISE EXCEPTION 'identity registration rejected' USING ERRCODE = 'T1002';
    END IF;
    INSERT INTO identity.caller_clients (
        tenant_id, caller_id, client_id, scopes, scope_digest
    ) VALUES (
        p_tenant_id, p_caller_id, p_client_id,
        identity.canonical_scopes(p_scopes), p_scope_digest
    );
    PERFORM identity.append_audit(
        p_tenant_id, p_caller_id, p_operation_id, 'FACT_REGISTERED',
        'CALLER_CLIENT', p_client_id, p_client_id, 0, 1,
        v_fence.fence_epoch, v_change_digest, p_evidence_digest
    );
    RETURN 1;
END
$function$;

CREATE FUNCTION identity.register_issuer_scope(
    p_tenant_id text,
    p_caller_id text,
    p_issuer text,
    p_scopes text[],
    p_scope_digest text,
    p_not_before timestamptz,
    p_not_after timestamptz,
    p_operation_id uuid,
    p_evidence_digest text
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
    v_replay bigint;
    v_fence identity.caller_task_authorization_fences%ROWTYPE;
    v_change_digest text;
BEGIN
    PERFORM identity.assert_scope(p_tenant_id, p_caller_id);
    v_fence := identity.lock_caller_fence(p_tenant_id, p_caller_id);
    v_change_digest := identity.change_digest(pg_catalog.jsonb_build_object(
        'operation', 'register_issuer_scope',
        'tenant_id', p_tenant_id,
        'caller_id', p_caller_id,
        'issuer', p_issuer,
        'scopes', identity.canonical_scopes(p_scopes),
        'scope_digest', p_scope_digest,
        'not_before', pg_catalog.to_jsonb(p_not_before AT TIME ZONE 'UTC'),
        'not_after', pg_catalog.to_jsonb(p_not_after AT TIME ZONE 'UTC'),
        'evidence_digest', p_evidence_digest
    ));
    v_replay := identity.replayed_revision(
        p_tenant_id, p_caller_id, p_operation_id, 'FACT_REGISTERED',
        'ISSUER_SCOPE', p_issuer, p_issuer, v_change_digest
    );
    IF v_replay IS NOT NULL THEN RETURN v_replay; END IF;
    IF NOT identity.are_valid_scopes(p_scopes)
        OR NOT identity.is_digest(p_scope_digest)
        OR NOT identity.is_digest(p_evidence_digest)
        OR p_not_after IS NOT NULL AND p_not_after <= p_not_before
    THEN
        RAISE EXCEPTION 'identity registration rejected' USING ERRCODE = 'T1002';
    END IF;
    INSERT INTO identity.caller_actor_issuer_scopes (
        tenant_id, caller_id, issuer, scopes, scope_digest, not_before, not_after
    ) VALUES (
        p_tenant_id, p_caller_id, p_issuer, identity.canonical_scopes(p_scopes),
        p_scope_digest, p_not_before, p_not_after
    );
    PERFORM identity.append_audit(
        p_tenant_id, p_caller_id, p_operation_id, 'FACT_REGISTERED',
        'ISSUER_SCOPE', p_issuer, p_issuer, 0, 1,
        v_fence.fence_epoch, v_change_digest, p_evidence_digest
    );
    RETURN 1;
END
$function$;

CREATE FUNCTION identity.rotate_issuer_scope(
    p_tenant_id text,
    p_caller_id text,
    p_issuer text,
    p_scopes text[],
    p_scope_digest text,
    p_not_before timestamptz,
    p_not_after timestamptz,
    p_operation_id uuid,
    p_evidence_digest text
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
    v_replay bigint;
    v_issuer identity.caller_actor_issuer_scopes%ROWTYPE;
    v_fence identity.caller_task_authorization_fences%ROWTYPE;
    v_new_revision bigint;
    v_change_digest text;
BEGIN
    PERFORM identity.assert_scope(p_tenant_id, p_caller_id);
    v_fence := identity.lock_caller_fence(p_tenant_id, p_caller_id);
    v_change_digest := identity.change_digest(pg_catalog.jsonb_build_object(
        'operation', 'rotate_issuer_scope',
        'tenant_id', p_tenant_id,
        'caller_id', p_caller_id,
        'issuer', p_issuer,
        'scopes', identity.canonical_scopes(p_scopes),
        'scope_digest', p_scope_digest,
        'not_before', pg_catalog.to_jsonb(p_not_before AT TIME ZONE 'UTC'),
        'not_after', pg_catalog.to_jsonb(p_not_after AT TIME ZONE 'UTC'),
        'evidence_digest', p_evidence_digest
    ));
    v_replay := identity.replayed_revision(
        p_tenant_id, p_caller_id, p_operation_id, 'ISSUER_SCOPE_ROTATED',
        'ISSUER_SCOPE', p_issuer, p_issuer, v_change_digest
    );
    IF v_replay IS NOT NULL THEN RETURN v_replay; END IF;
    SELECT * INTO v_issuer
    FROM identity.caller_actor_issuer_scopes
    WHERE tenant_id = p_tenant_id COLLATE "C"
        AND caller_id = p_caller_id COLLATE "C"
        AND issuer = p_issuer COLLATE "C"
    FOR UPDATE;
    IF NOT FOUND OR v_issuer.state = 'REVOKED'
        OR v_issuer.scopes IS DISTINCT FROM identity.canonical_scopes(p_scopes)
        OR (v_issuer.scope_digest COLLATE "C") <> (p_scope_digest COLLATE "C")
        OR NOT identity.is_digest(p_evidence_digest)
        OR p_not_after IS NOT NULL AND p_not_after <= p_not_before
        OR p_not_before > v_issuer.not_before
        OR v_issuer.not_after IS NULL AND p_not_after IS NOT NULL
        OR v_issuer.not_after IS NOT NULL AND (
            p_not_after IS NULL OR p_not_after < v_issuer.not_after
        )
    THEN
        RAISE EXCEPTION 'identity rotation rejected' USING ERRCODE = 'T1002';
    END IF;
    v_new_revision := v_issuer.revision + 1;
    UPDATE identity.caller_actor_issuer_scopes
    SET not_before = p_not_before,
        not_after = p_not_after,
        revision = v_new_revision,
        updated_at = clock_timestamp()
    WHERE tenant_id = v_issuer.tenant_id COLLATE "C"
        AND caller_id = v_issuer.caller_id COLLATE "C"
        AND issuer = v_issuer.issuer COLLATE "C";
    PERFORM identity.append_audit(
        p_tenant_id, p_caller_id, p_operation_id, 'ISSUER_SCOPE_ROTATED',
        'ISSUER_SCOPE', p_issuer, p_issuer, v_issuer.revision,
        v_new_revision, v_fence.fence_epoch, v_change_digest, p_evidence_digest
    );
    RETURN v_new_revision;
END
$function$;

CREATE FUNCTION identity.register_signing_key(
    p_tenant_id text,
    p_caller_id text,
    p_issuer text,
    p_key_id text,
    p_public_key text,
    p_key_fingerprint text,
    p_alg text,
    p_allowed_client_ids text[],
    p_allowed_audiences text[],
    p_allowed_workspaces text[],
    p_allowed_end_user_issuers text[],
    p_allowed_agent_ids text[],
    p_allowed_agent_scopes text[],
    p_allowed_session_issuers text[],
    p_session_mode text,
    p_not_before timestamptz,
    p_not_after timestamptz,
    p_operation_id uuid,
    p_evidence_digest text
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
    v_replay bigint;
    v_fence identity.caller_task_authorization_fences%ROWTYPE;
    v_issuer_scopes text[];
    v_issuer_not_before timestamptz;
    v_issuer_not_after timestamptz;
    v_change_digest text;
BEGIN
    PERFORM identity.assert_scope(p_tenant_id, p_caller_id);
    v_fence := identity.lock_caller_fence(p_tenant_id, p_caller_id);
    v_change_digest := identity.change_digest(pg_catalog.jsonb_build_object(
        'operation', 'register_signing_key',
        'tenant_id', p_tenant_id,
        'caller_id', p_caller_id,
        'issuer', p_issuer,
        'key_id', p_key_id,
        'public_key', p_public_key,
        'key_fingerprint', p_key_fingerprint,
        'alg', p_alg,
        'allowed_client_ids', identity.canonical_scopes(p_allowed_client_ids),
        'allowed_audiences', identity.canonical_scopes(p_allowed_audiences),
        'allowed_workspaces', identity.canonical_scopes(p_allowed_workspaces),
        'allowed_end_user_issuers', identity.canonical_scopes(p_allowed_end_user_issuers),
        'allowed_agent_ids', identity.canonical_scopes(p_allowed_agent_ids),
        'allowed_agent_scopes', identity.canonical_scopes(p_allowed_agent_scopes),
        'allowed_session_issuers', identity.canonical_scopes(p_allowed_session_issuers),
        'session_mode', p_session_mode,
        'not_before', pg_catalog.to_jsonb(p_not_before AT TIME ZONE 'UTC'),
        'not_after', pg_catalog.to_jsonb(p_not_after AT TIME ZONE 'UTC'),
        'evidence_digest', p_evidence_digest
    ));
    v_replay := identity.replayed_revision(
        p_tenant_id, p_caller_id, p_operation_id, 'FACT_REGISTERED',
        'SIGNING_KEY', p_issuer, p_key_id, v_change_digest
    );
    IF v_replay IS NOT NULL THEN RETURN v_replay; END IF;
    SELECT scopes, not_before, not_after
    INTO v_issuer_scopes, v_issuer_not_before, v_issuer_not_after
    FROM identity.caller_actor_issuer_scopes
    WHERE tenant_id = p_tenant_id COLLATE "C"
        AND caller_id = p_caller_id COLLATE "C"
        AND issuer = p_issuer COLLATE "C"
        AND state = 'ACTIVE'
        AND not_before <= clock_timestamp()
        AND (not_after IS NULL OR not_after > clock_timestamp())
    FOR SHARE;
    IF NOT FOUND OR NOT identity.are_valid_scope_values(p_allowed_client_ids)
        OR NOT identity.are_valid_scope_values(p_allowed_audiences)
        OR NOT identity.are_valid_scope_values(p_allowed_workspaces)
        OR NOT identity.are_valid_scope_values(p_allowed_end_user_issuers)
        OR NOT identity.are_valid_scope_values(p_allowed_agent_ids)
        OR NOT identity.are_valid_scope_values(p_allowed_agent_scopes)
        OR NOT identity.are_valid_scope_values(p_allowed_session_issuers)
        OR NOT (identity.canonical_scopes(p_allowed_agent_scopes) <@ v_issuer_scopes)
        OR EXISTS (
            SELECT 1
            FROM pg_catalog.unnest(p_allowed_client_ids) AS requested(client_id)
            WHERE NOT EXISTS (
                SELECT 1 FROM identity.caller_clients client
                WHERE client.tenant_id = p_tenant_id COLLATE "C"
                    AND client.caller_id = p_caller_id COLLATE "C"
                    AND client.client_id = requested.client_id COLLATE "C"
                    AND client.state = 'ACTIVE'
            )
        )
        OR NOT identity.is_digest(p_key_fingerprint)
        OR NOT identity.is_digest(p_evidence_digest)
        OR NOT identity.is_public_key_material(p_public_key)
        OR (p_alg COLLATE "C") <> 'EdDSA'
        OR p_session_mode NOT IN ('SERVER_MANAGED', 'CALLER_ASSERTED')
        OR p_session_mode = 'CALLER_ASSERTED'
            AND pg_catalog.cardinality(p_allowed_session_issuers) = 0
        OR p_session_mode = 'SERVER_MANAGED'
            AND pg_catalog.cardinality(p_allowed_session_issuers) <> 0
        OR p_not_after IS NOT NULL AND p_not_after <= p_not_before
        OR p_not_before < v_issuer_not_before
        OR v_issuer_not_after IS NOT NULL AND (
            p_not_after IS NULL OR p_not_after > v_issuer_not_after
        )
    THEN
        RAISE EXCEPTION 'identity registration rejected' USING ERRCODE = 'T1002';
    END IF;
    INSERT INTO identity.caller_actor_signing_keys (
        tenant_id, caller_id, issuer, key_id, public_key, key_fingerprint, alg,
        allowed_client_ids, allowed_audiences, allowed_workspaces,
        allowed_end_user_issuers, allowed_agent_ids, allowed_agent_scopes,
        allowed_session_issuers, session_mode, not_before, not_after
    ) VALUES (
        p_tenant_id, p_caller_id, p_issuer, p_key_id, p_public_key,
        p_key_fingerprint, p_alg,
        identity.canonical_scopes(p_allowed_client_ids),
        identity.canonical_scopes(p_allowed_audiences),
        identity.canonical_scopes(p_allowed_workspaces),
        identity.canonical_scopes(p_allowed_end_user_issuers),
        identity.canonical_scopes(p_allowed_agent_ids),
        identity.canonical_scopes(p_allowed_agent_scopes),
        identity.canonical_scopes(p_allowed_session_issuers),
        p_session_mode, p_not_before, p_not_after
    );
    PERFORM identity.append_audit(
        p_tenant_id, p_caller_id, p_operation_id, 'FACT_REGISTERED',
        'SIGNING_KEY', p_issuer, p_key_id, 0, 1,
        v_fence.fence_epoch, v_change_digest, p_evidence_digest
    );
    RETURN 1;
END
$function$;

CREATE FUNCTION identity.retire_signing_key(
    p_tenant_id text,
    p_caller_id text,
    p_issuer text,
    p_key_id text,
    p_operation_id uuid,
    p_evidence_digest text
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
    v_replay bigint;
    v_key identity.caller_actor_signing_keys%ROWTYPE;
    v_fence identity.caller_task_authorization_fences%ROWTYPE;
    v_new_revision bigint;
    v_change_digest text;
BEGIN
    PERFORM identity.assert_scope(p_tenant_id, p_caller_id);
    v_fence := identity.lock_caller_fence(p_tenant_id, p_caller_id);
    v_change_digest := identity.change_digest(pg_catalog.jsonb_build_object(
        'operation', 'retire_signing_key',
        'tenant_id', p_tenant_id,
        'caller_id', p_caller_id,
        'issuer', p_issuer,
        'key_id', p_key_id,
        'evidence_digest', p_evidence_digest
    ));
    v_replay := identity.replayed_revision(
        p_tenant_id, p_caller_id, p_operation_id, 'KEY_RETIRING',
        'SIGNING_KEY', p_issuer, p_key_id, v_change_digest
    );
    IF v_replay IS NOT NULL THEN RETURN v_replay; END IF;
    SELECT * INTO v_key
    FROM identity.caller_actor_signing_keys
    WHERE tenant_id = p_tenant_id COLLATE "C"
        AND caller_id = p_caller_id COLLATE "C"
        AND issuer = p_issuer COLLATE "C"
        AND key_id = p_key_id COLLATE "C"
    FOR UPDATE;
    IF NOT FOUND OR v_key.state = 'REVOKED' OR NOT identity.is_digest(p_evidence_digest)
    THEN
        RAISE EXCEPTION 'identity rotation rejected' USING ERRCODE = 'T1002';
    END IF;
    IF v_key.state = 'RETIRING' THEN
        RETURN v_key.revision;
    END IF;
    v_new_revision := v_key.revision + 1;
    UPDATE identity.caller_actor_signing_keys
    SET state = 'RETIRING',
        revision = v_new_revision,
        updated_at = clock_timestamp()
    WHERE tenant_id = v_key.tenant_id COLLATE "C"
        AND caller_id = v_key.caller_id COLLATE "C"
        AND issuer = v_key.issuer COLLATE "C"
        AND key_id = v_key.key_id COLLATE "C";
    PERFORM identity.append_audit(
        p_tenant_id, p_caller_id, p_operation_id, 'KEY_RETIRING',
        'SIGNING_KEY', p_issuer, p_key_id, v_key.revision, v_new_revision,
        v_fence.fence_epoch, v_change_digest, p_evidence_digest
    );
    RETURN v_new_revision;
END
$function$;

CREATE FUNCTION identity.register_session(
    p_tenant_id text,
    p_caller_id text,
    p_session_issuer text,
    p_session_id text,
    p_session_epoch text,
    p_client_id text,
    p_signing_key_issuer text,
    p_signing_key_id text,
    p_not_before timestamptz,
    p_not_after timestamptz,
    p_operation_id uuid,
    p_evidence_digest text
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
    v_replay bigint;
    v_fence identity.caller_task_authorization_fences%ROWTYPE;
    v_change_digest text;
BEGIN
    PERFORM identity.assert_scope(p_tenant_id, p_caller_id);
    v_fence := identity.lock_caller_fence(p_tenant_id, p_caller_id);
    v_change_digest := identity.change_digest(pg_catalog.jsonb_build_object(
        'operation', 'register_session',
        'tenant_id', p_tenant_id,
        'caller_id', p_caller_id,
        'session_issuer', p_session_issuer,
        'session_id', p_session_id,
        'session_epoch', p_session_epoch,
        'client_id', p_client_id,
        'signing_key_issuer', p_signing_key_issuer,
        'signing_key_id', p_signing_key_id,
        'not_before', pg_catalog.to_jsonb(p_not_before AT TIME ZONE 'UTC'),
        'not_after', pg_catalog.to_jsonb(p_not_after AT TIME ZONE 'UTC'),
        'evidence_digest', p_evidence_digest
    ));
    v_replay := identity.replayed_revision(
        p_tenant_id, p_caller_id, p_operation_id, 'FACT_REGISTERED',
        'SESSION', p_session_issuer, p_session_id, v_change_digest
    );
    IF v_replay IS NOT NULL THEN RETURN v_replay; END IF;
    IF NOT EXISTS (
        SELECT 1 FROM identity.caller_clients
        WHERE tenant_id = p_tenant_id COLLATE "C"
            AND caller_id = p_caller_id COLLATE "C"
            AND client_id = p_client_id COLLATE "C"
            AND state = 'ACTIVE'
    ) OR NOT EXISTS (
        SELECT 1 FROM identity.caller_actor_signing_keys
        WHERE tenant_id = p_tenant_id COLLATE "C"
            AND caller_id = p_caller_id COLLATE "C"
            AND issuer = p_signing_key_issuer COLLATE "C"
            AND key_id = p_signing_key_id COLLATE "C"
            AND state = 'ACTIVE'
            AND not_before <= clock_timestamp()
            AND (not_after IS NULL OR not_after > clock_timestamp())
            AND p_client_id COLLATE "C" = ANY (allowed_client_ids)
            AND (
                session_mode = 'SERVER_MANAGED'
                OR session_mode = 'CALLER_ASSERTED'
                    AND p_session_issuer COLLATE "C" = ANY (allowed_session_issuers)
            )
    ) OR NOT identity.is_digest(p_evidence_digest)
        OR p_not_after IS NOT NULL AND p_not_after <= p_not_before
    THEN
        RAISE EXCEPTION 'identity registration rejected' USING ERRCODE = 'T1002';
    END IF;
    INSERT INTO identity.caller_actor_sessions (
        tenant_id, caller_id, session_issuer, session_id, session_epoch, client_id,
        signing_key_issuer, signing_key_id, not_before, not_after
    ) VALUES (
        p_tenant_id, p_caller_id, p_session_issuer, p_session_id, p_session_epoch,
        p_client_id, p_signing_key_issuer, p_signing_key_id, p_not_before, p_not_after
    );
    PERFORM identity.append_audit(
        p_tenant_id, p_caller_id, p_operation_id, 'FACT_REGISTERED',
        'SESSION', p_session_issuer, p_session_id, 0, 1,
        v_fence.fence_epoch, v_change_digest, p_evidence_digest
    );
    RETURN 1;
END
$function$;

CREATE FUNCTION identity.rotate_session(
    p_tenant_id text,
    p_caller_id text,
    p_session_issuer text,
    p_session_id text,
    p_session_epoch text,
    p_client_id text,
    p_signing_key_issuer text,
    p_signing_key_id text,
    p_not_before timestamptz,
    p_not_after timestamptz,
    p_operation_id uuid,
    p_evidence_digest text
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
    v_replay bigint;
    v_session identity.caller_actor_sessions%ROWTYPE;
    v_fence identity.caller_task_authorization_fences%ROWTYPE;
    v_new_revision bigint;
    v_revocation_id uuid;
    v_new_epoch bigint;
    v_change_digest text;
BEGIN
    PERFORM identity.assert_scope(p_tenant_id, p_caller_id);
    v_fence := identity.lock_caller_fence(p_tenant_id, p_caller_id);
    v_change_digest := identity.change_digest(pg_catalog.jsonb_build_object(
        'operation', 'rotate_session',
        'tenant_id', p_tenant_id,
        'caller_id', p_caller_id,
        'session_issuer', p_session_issuer,
        'session_id', p_session_id,
        'session_epoch', p_session_epoch,
        'client_id', p_client_id,
        'signing_key_issuer', p_signing_key_issuer,
        'signing_key_id', p_signing_key_id,
        'not_before', pg_catalog.to_jsonb(p_not_before AT TIME ZONE 'UTC'),
        'not_after', pg_catalog.to_jsonb(p_not_after AT TIME ZONE 'UTC'),
        'evidence_digest', p_evidence_digest
    ));
    v_replay := identity.replayed_revision(
        p_tenant_id, p_caller_id, p_operation_id, 'SESSION_ROTATED',
        'SESSION', p_session_issuer, p_session_id, v_change_digest
    );
    IF v_replay IS NOT NULL THEN RETURN v_replay; END IF;
    SELECT * INTO v_session
    FROM identity.caller_actor_sessions
    WHERE tenant_id = p_tenant_id COLLATE "C"
        AND caller_id = p_caller_id COLLATE "C"
        AND session_issuer = p_session_issuer COLLATE "C"
        AND session_id = p_session_id COLLATE "C"
    FOR UPDATE;
    IF NOT FOUND OR v_session.state = 'REVOKED'
        OR (v_session.session_epoch COLLATE "C") = (p_session_epoch COLLATE "C")
        OR EXISTS (
            SELECT 1
            FROM identity.caller_revocations revocation
            WHERE revocation.tenant_id = p_tenant_id COLLATE "C"
                AND revocation.caller_id = p_caller_id COLLATE "C"
                AND revocation.subject_kind = 'SESSION'
                AND revocation.reason_code = 'SESSION_ROTATED'
                AND revocation.subject_issuer = p_session_issuer COLLATE "C"
                AND revocation.subject_id = p_session_id COLLATE "C"
                AND revocation.session_id = p_session_id COLLATE "C"
                AND revocation.session_epoch = p_session_epoch COLLATE "C"
        )
        OR (v_session.client_id COLLATE "C") <> (p_client_id COLLATE "C")
        OR NOT EXISTS (
            SELECT 1 FROM identity.caller_actor_signing_keys
            WHERE tenant_id = p_tenant_id COLLATE "C"
                AND caller_id = p_caller_id COLLATE "C"
                AND issuer = p_signing_key_issuer COLLATE "C"
                AND key_id = p_signing_key_id COLLATE "C"
                AND state = 'ACTIVE'
                AND not_before <= clock_timestamp()
                AND (not_after IS NULL OR not_after > clock_timestamp())
                AND p_client_id COLLATE "C" = ANY (allowed_client_ids)
                AND (
                    session_mode = 'SERVER_MANAGED'
                    OR session_mode = 'CALLER_ASSERTED'
                        AND p_session_issuer COLLATE "C" = ANY (allowed_session_issuers)
                )
        )
        OR NOT identity.is_digest(p_evidence_digest)
        OR p_not_after IS NOT NULL AND p_not_after <= p_not_before
    THEN
        RAISE EXCEPTION 'identity rotation rejected' USING ERRCODE = 'T1002';
    END IF;
    v_new_revision := v_session.revision + 1;
    v_new_epoch := v_fence.fence_epoch + 1;
    INSERT INTO identity.caller_revocations (
        tenant_id, caller_id, subject_kind, subject_issuer, subject_id,
        session_id, session_epoch,
        fact_revision, fence_epoch, reason_code, evidence_digest
    ) VALUES (
        p_tenant_id, p_caller_id, 'SESSION', p_session_issuer,
        p_session_id, p_session_id, v_session.session_epoch,
        v_new_revision, v_new_epoch, 'SESSION_ROTATED', p_evidence_digest
    ) RETURNING revocation_id INTO v_revocation_id;
    UPDATE identity.caller_actor_sessions
    SET session_epoch = p_session_epoch,
        signing_key_issuer = p_signing_key_issuer,
        signing_key_id = p_signing_key_id,
        not_before = p_not_before,
        not_after = p_not_after,
        revision = v_new_revision,
        updated_at = clock_timestamp()
    WHERE tenant_id = v_session.tenant_id COLLATE "C"
        AND caller_id = v_session.caller_id COLLATE "C"
        AND session_issuer = v_session.session_issuer COLLATE "C"
        AND session_id = v_session.session_id COLLATE "C";
    UPDATE identity.caller_task_authorization_fences
    SET fence_epoch = v_new_epoch,
        last_revocation_id = v_revocation_id,
        updated_at = clock_timestamp()
    WHERE tenant_id = p_tenant_id COLLATE "C"
        AND caller_id = p_caller_id COLLATE "C";
    PERFORM identity.append_audit(
        p_tenant_id, p_caller_id, p_operation_id, 'SESSION_ROTATED',
        'SESSION', p_session_issuer, p_session_id, v_session.revision,
        v_new_revision, v_new_epoch, v_change_digest, p_evidence_digest
    );
    RETURN v_new_revision;
END
$function$;

CREATE FUNCTION identity.register_delegation(
    p_tenant_id text,
    p_caller_id text,
    p_grant_ref text,
    p_issuer text,
    p_subject text,
    p_audience text,
    p_client_id text,
    p_scopes text[],
    p_scope_digest text,
    p_delegation_key_issuer text,
    p_delegation_key_id text,
    p_delegation_key_fingerprint text,
    p_expires_at timestamptz,
    p_operation_id uuid,
    p_evidence_digest text
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
    v_replay bigint;
    v_fence identity.caller_task_authorization_fences%ROWTYPE;
    v_change_digest text;
BEGIN
    PERFORM identity.assert_scope(p_tenant_id, p_caller_id);
    v_fence := identity.lock_caller_fence(p_tenant_id, p_caller_id);
    v_change_digest := identity.change_digest(pg_catalog.jsonb_build_object(
        'operation', 'register_delegation',
        'tenant_id', p_tenant_id,
        'caller_id', p_caller_id,
        'grant_ref', p_grant_ref,
        'issuer', p_issuer,
        'subject', p_subject,
        'audience', p_audience,
        'client_id', p_client_id,
        'scopes', identity.canonical_scopes(p_scopes),
        'scope_digest', p_scope_digest,
        'delegation_key_issuer', p_delegation_key_issuer,
        'delegation_key_id', p_delegation_key_id,
        'delegation_key_fingerprint', p_delegation_key_fingerprint,
        'expires_at', pg_catalog.to_jsonb(p_expires_at AT TIME ZONE 'UTC'),
        'evidence_digest', p_evidence_digest
    ));
    v_replay := identity.replayed_revision(
        p_tenant_id, p_caller_id, p_operation_id, 'FACT_REGISTERED',
        'DELEGATION', p_issuer, p_grant_ref, v_change_digest
    );
    IF v_replay IS NOT NULL THEN RETURN v_replay; END IF;
    IF NOT identity.are_valid_scopes(p_scopes)
        OR NOT identity.is_digest(p_scope_digest)
        OR NOT identity.is_digest(p_delegation_key_fingerprint)
        OR NOT identity.is_digest(p_evidence_digest)
        OR (p_issuer COLLATE "C") <> (p_delegation_key_issuer COLLATE "C")
        OR NOT EXISTS (
            SELECT 1 FROM identity.caller_clients
            WHERE tenant_id = p_tenant_id COLLATE "C"
                AND caller_id = p_caller_id COLLATE "C"
                AND client_id = p_client_id COLLATE "C"
                AND state = 'ACTIVE'
                AND identity.canonical_scopes(p_scopes) <@ scopes
        )
        OR NOT EXISTS (
            SELECT 1 FROM identity.caller_actor_signing_keys key
            JOIN identity.caller_actor_issuer_scopes issuer_scope USING (
                tenant_id, caller_id, issuer
            )
            WHERE key.tenant_id = p_tenant_id COLLATE "C"
                AND key.caller_id = p_caller_id COLLATE "C"
                AND key.issuer = p_delegation_key_issuer COLLATE "C"
                AND key.key_id = p_delegation_key_id COLLATE "C"
                AND key.key_fingerprint = p_delegation_key_fingerprint COLLATE "C"
                AND key.state = 'ACTIVE'
                AND key.not_before <= clock_timestamp()
                AND (key.not_after IS NULL OR key.not_after > clock_timestamp())
                AND (key.not_after IS NULL OR p_expires_at <= key.not_after)
                AND p_client_id COLLATE "C" = ANY (key.allowed_client_ids)
                AND identity.canonical_scopes(p_scopes) <@ key.allowed_agent_scopes
                AND issuer_scope.state = 'ACTIVE'
                AND issuer_scope.not_before <= clock_timestamp()
                AND (issuer_scope.not_after IS NULL OR issuer_scope.not_after > clock_timestamp())
                AND identity.canonical_scopes(p_scopes) <@ issuer_scope.scopes
        )
    THEN
        RAISE EXCEPTION 'identity registration rejected' USING ERRCODE = 'T1002';
    END IF;
    INSERT INTO identity.caller_delegations (
        tenant_id, caller_id, grant_ref, issuer, subject, audience, client_id,
        scopes, scope_digest, delegation_key_issuer, delegation_key_id,
        delegation_key_fingerprint, expires_at
    ) VALUES (
        p_tenant_id, p_caller_id, p_grant_ref, p_issuer, p_subject, p_audience,
        p_client_id, identity.canonical_scopes(p_scopes), p_scope_digest,
        p_delegation_key_issuer, p_delegation_key_id, p_delegation_key_fingerprint,
        p_expires_at
    );
    PERFORM identity.append_audit(
        p_tenant_id, p_caller_id, p_operation_id, 'FACT_REGISTERED',
        'DELEGATION', p_issuer, p_grant_ref, 0, 1,
        v_fence.fence_epoch, v_change_digest, p_evidence_digest
    );
    RETURN 1;
END
$function$;

CREATE FUNCTION identity.rotate_delegation_key(
    p_tenant_id text,
    p_caller_id text,
    p_grant_ref text,
    p_delegation_key_issuer text,
    p_delegation_key_id text,
    p_delegation_key_fingerprint text,
    p_operation_id uuid,
    p_evidence_digest text
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
    v_replay bigint;
    v_delegation identity.caller_delegations%ROWTYPE;
    v_fence identity.caller_task_authorization_fences%ROWTYPE;
    v_new_revision bigint;
    v_change_digest text;
BEGIN
    PERFORM identity.assert_scope(p_tenant_id, p_caller_id);
    v_fence := identity.lock_caller_fence(p_tenant_id, p_caller_id);
    v_change_digest := identity.change_digest(pg_catalog.jsonb_build_object(
        'operation', 'rotate_delegation_key',
        'tenant_id', p_tenant_id,
        'caller_id', p_caller_id,
        'grant_ref', p_grant_ref,
        'delegation_key_issuer', p_delegation_key_issuer,
        'delegation_key_id', p_delegation_key_id,
        'delegation_key_fingerprint', p_delegation_key_fingerprint,
        'evidence_digest', p_evidence_digest
    ));
    v_replay := identity.replayed_revision(
        p_tenant_id, p_caller_id, p_operation_id, 'DELEGATION_KEY_ROTATED',
        'DELEGATION', p_delegation_key_issuer, p_grant_ref, v_change_digest
    );
    IF v_replay IS NOT NULL THEN RETURN v_replay; END IF;
    SELECT * INTO v_delegation
    FROM identity.caller_delegations
    WHERE tenant_id = p_tenant_id COLLATE "C"
        AND caller_id = p_caller_id COLLATE "C"
        AND grant_ref = p_grant_ref COLLATE "C"
    FOR UPDATE;
    IF NOT FOUND OR v_delegation.state = 'REVOKED'
        OR (v_delegation.issuer COLLATE "C") <> (p_delegation_key_issuer COLLATE "C")
        OR NOT EXISTS (
            SELECT 1 FROM identity.caller_actor_signing_keys key
            WHERE key.tenant_id = p_tenant_id COLLATE "C"
                AND key.caller_id = p_caller_id COLLATE "C"
                AND key.issuer = p_delegation_key_issuer COLLATE "C"
                AND key.key_id = p_delegation_key_id COLLATE "C"
                AND key.key_fingerprint = p_delegation_key_fingerprint COLLATE "C"
                AND key.state = 'ACTIVE'
                AND key.not_before <= clock_timestamp()
                AND (key.not_after IS NULL OR key.not_after > clock_timestamp())
                AND (key.not_after IS NULL OR v_delegation.expires_at <= key.not_after)
                AND v_delegation.client_id COLLATE "C" = ANY (key.allowed_client_ids)
                AND v_delegation.scopes <@ key.allowed_agent_scopes
        )
        OR NOT identity.is_digest(p_evidence_digest)
    THEN
        RAISE EXCEPTION 'identity rotation rejected' USING ERRCODE = 'T1002';
    END IF;
    v_new_revision := v_delegation.revision + 1;
    UPDATE identity.caller_delegations
    SET delegation_key_id = p_delegation_key_id,
        delegation_key_fingerprint = p_delegation_key_fingerprint,
        revision = v_new_revision,
        updated_at = clock_timestamp()
    WHERE tenant_id = v_delegation.tenant_id COLLATE "C"
        AND caller_id = v_delegation.caller_id COLLATE "C"
        AND grant_ref = v_delegation.grant_ref COLLATE "C";
    PERFORM identity.append_audit(
        p_tenant_id, p_caller_id, p_operation_id, 'DELEGATION_KEY_ROTATED',
        'DELEGATION', p_delegation_key_issuer, p_grant_ref,
        v_delegation.revision, v_new_revision,
        v_fence.fence_epoch, v_change_digest, p_evidence_digest
    );
    RETURN v_new_revision;
END
$function$;

CREATE FUNCTION identity.revoke_identity_fact(
    p_tenant_id text,
    p_caller_id text,
    p_subject_kind text,
    p_subject_issuer text,
    p_subject_id text,
    p_reason_code text,
    p_operation_id uuid,
    p_evidence_digest text
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
    v_replay bigint;
    v_fence identity.caller_task_authorization_fences%ROWTYPE;
    v_state text;
    v_revision bigint;
    v_revocation_id uuid;
    v_new_epoch bigint;
    v_change_digest text;
    v_revoked_at timestamptz;
    v_replay_epoch bigint;
BEGIN
    PERFORM identity.assert_scope(p_tenant_id, p_caller_id);
    v_fence := identity.lock_caller_fence(p_tenant_id, p_caller_id);
    v_change_digest := identity.change_digest(pg_catalog.jsonb_build_object(
        'operation', 'revoke_identity_fact',
        'tenant_id', p_tenant_id,
        'caller_id', p_caller_id,
        'subject_kind', p_subject_kind,
        'subject_issuer', p_subject_issuer,
        'subject_id', p_subject_id,
        'reason_code', p_reason_code,
        'evidence_digest', p_evidence_digest
    ));
    v_replay := identity.replayed_revision(
        p_tenant_id, p_caller_id, p_operation_id, 'FACT_REVOKED',
        p_subject_kind, p_subject_issuer, p_subject_id, v_change_digest
    );
    IF v_replay IS NOT NULL THEN
        SELECT fence_epoch INTO v_replay_epoch
        FROM identity.identity_security_audit
        WHERE tenant_id = p_tenant_id COLLATE "C"
            AND caller_id = p_caller_id COLLATE "C"
            AND operation_id = p_operation_id;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'identity operation conflict' USING ERRCODE = 'T1002';
        END IF;
        RETURN v_replay_epoch;
    END IF;
    IF NOT identity.is_digest(p_evidence_digest)
        OR p_reason_code NOT IN (
            'CLIENT_DISABLED', 'ISSUER_SCOPE_REMOVED', 'KEY_COMPROMISE', 'KEY_RETIRED',
            'SESSION_REVOKED', 'DELEGATION_REVOKED', 'ADMIN_REVOKE'
        )
    THEN
        RAISE EXCEPTION 'identity revocation rejected' USING ERRCODE = 'T1002';
    END IF;
    v_revoked_at := clock_timestamp();
    IF p_subject_kind = 'CALLER_CLIENT' THEN
        SELECT state, revision INTO v_state, v_revision
        FROM identity.caller_clients
        WHERE tenant_id = p_tenant_id COLLATE "C"
            AND caller_id = p_caller_id COLLATE "C"
            AND client_id = p_subject_id COLLATE "C"
            AND (p_subject_issuer COLLATE "C") = (p_subject_id COLLATE "C")
        FOR UPDATE;
    ELSIF p_subject_kind = 'ISSUER_SCOPE' THEN
        SELECT state, revision INTO v_state, v_revision
        FROM identity.caller_actor_issuer_scopes
        WHERE tenant_id = p_tenant_id COLLATE "C"
            AND caller_id = p_caller_id COLLATE "C"
            AND issuer = p_subject_id COLLATE "C"
            AND (p_subject_issuer COLLATE "C") = (p_subject_id COLLATE "C")
        FOR UPDATE;
    ELSIF p_subject_kind = 'SIGNING_KEY' THEN
        SELECT state, revision INTO v_state, v_revision
        FROM identity.caller_actor_signing_keys
        WHERE tenant_id = p_tenant_id COLLATE "C"
            AND caller_id = p_caller_id COLLATE "C"
            AND issuer = p_subject_issuer COLLATE "C"
            AND key_id = p_subject_id COLLATE "C"
        FOR UPDATE;
    ELSIF p_subject_kind = 'SESSION' THEN
        SELECT state, revision INTO v_state, v_revision
        FROM identity.caller_actor_sessions
        WHERE tenant_id = p_tenant_id COLLATE "C"
            AND caller_id = p_caller_id COLLATE "C"
            AND session_issuer = p_subject_issuer COLLATE "C"
            AND session_id = p_subject_id COLLATE "C"
        FOR UPDATE;
    ELSIF p_subject_kind = 'DELEGATION' THEN
        SELECT state, revision INTO v_state, v_revision
        FROM identity.caller_delegations
        WHERE tenant_id = p_tenant_id COLLATE "C"
            AND caller_id = p_caller_id COLLATE "C"
            AND issuer = p_subject_issuer COLLATE "C"
            AND grant_ref = p_subject_id COLLATE "C"
        FOR UPDATE;
    ELSE
        RAISE EXCEPTION 'identity authorization rejected' USING ERRCODE = 'T1001';
    END IF;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'identity authorization rejected' USING ERRCODE = 'T1001';
    END IF;
    IF v_state = 'REVOKED' THEN
        RETURN v_fence.fence_epoch;
    END IF;

    v_revision := v_revision + 1;
    v_new_epoch := v_fence.fence_epoch + 1;
    INSERT INTO identity.caller_revocations (
        tenant_id, caller_id, subject_kind, subject_issuer, subject_id,
        fact_revision, fence_epoch, reason_code, evidence_digest, revoked_at
    ) VALUES (
        p_tenant_id, p_caller_id, p_subject_kind, p_subject_issuer, p_subject_id,
        v_revision, v_new_epoch, p_reason_code, p_evidence_digest, v_revoked_at
    ) RETURNING revocation_id INTO v_revocation_id;

    IF p_subject_kind = 'CALLER_CLIENT' THEN
        UPDATE identity.caller_clients
        SET state = 'REVOKED', revision = v_revision,
            revocation_revision = v_revision, revoked_at = v_revoked_at,
            updated_at = clock_timestamp()
        WHERE tenant_id = p_tenant_id COLLATE "C"
            AND caller_id = p_caller_id COLLATE "C"
            AND client_id = p_subject_id COLLATE "C";
    ELSIF p_subject_kind = 'ISSUER_SCOPE' THEN
        UPDATE identity.caller_actor_issuer_scopes
        SET state = 'REVOKED', revision = v_revision,
            revocation_revision = v_revision, revoked_at = v_revoked_at,
            updated_at = clock_timestamp()
        WHERE tenant_id = p_tenant_id COLLATE "C"
            AND caller_id = p_caller_id COLLATE "C"
            AND issuer = p_subject_id COLLATE "C";
    ELSIF p_subject_kind = 'SIGNING_KEY' THEN
        UPDATE identity.caller_actor_signing_keys
        SET state = 'REVOKED', revision = v_revision,
            revocation_revision = v_revision, revoked_at = v_revoked_at,
            updated_at = clock_timestamp()
        WHERE tenant_id = p_tenant_id COLLATE "C"
            AND caller_id = p_caller_id COLLATE "C"
            AND issuer = p_subject_issuer COLLATE "C"
            AND key_id = p_subject_id COLLATE "C";
    ELSIF p_subject_kind = 'SESSION' THEN
        UPDATE identity.caller_actor_sessions
        SET state = 'REVOKED', revision = v_revision,
            revocation_revision = v_revision, revoked_at = v_revoked_at,
            updated_at = clock_timestamp()
        WHERE tenant_id = p_tenant_id COLLATE "C"
            AND caller_id = p_caller_id COLLATE "C"
            AND session_issuer = p_subject_issuer COLLATE "C"
            AND session_id = p_subject_id COLLATE "C";
    ELSE
        UPDATE identity.caller_delegations
        SET state = 'REVOKED', revision = v_revision,
            revocation_revision = v_revision, revoked_at = v_revoked_at,
            updated_at = clock_timestamp()
        WHERE tenant_id = p_tenant_id COLLATE "C"
            AND caller_id = p_caller_id COLLATE "C"
            AND issuer = p_subject_issuer COLLATE "C"
            AND grant_ref = p_subject_id COLLATE "C";
    END IF;

    UPDATE identity.caller_task_authorization_fences
    SET fence_epoch = v_new_epoch,
        last_revocation_id = v_revocation_id,
        updated_at = clock_timestamp()
    WHERE tenant_id = p_tenant_id COLLATE "C"
        AND caller_id = p_caller_id COLLATE "C";
    PERFORM identity.append_audit(
        p_tenant_id, p_caller_id, p_operation_id, 'FACT_REVOKED',
        p_subject_kind, p_subject_issuer, p_subject_id,
        v_revision - 1, v_revision, v_new_epoch, v_change_digest, p_evidence_digest
    );
    RETURN v_new_epoch;
END
$function$;

CREATE FUNCTION identity.get_current_snapshot(
    p_tenant_id text,
    p_caller_id text,
    p_client_id text,
    p_delegation_grant_refs text[]
) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = '' AS $function$
DECLARE
    v_snapshot jsonb;
BEGIN
    PERFORM identity.assert_scope(p_tenant_id, p_caller_id);
    IF NOT EXISTS (
        SELECT 1 FROM identity.caller_task_authorization_fences
        WHERE tenant_id = p_tenant_id COLLATE "C"
            AND caller_id = p_caller_id COLLATE "C"
    ) THEN
        RAISE EXCEPTION 'identity authorization rejected' USING ERRCODE = 'T1001';
    END IF;
    SELECT jsonb_build_object(
        'schema_version', 1,
        'contract_schema_version', 1,
        'tenant_id', fence.tenant_id,
        'caller_id', fence.caller_id,
        'requested_client_id', p_client_id,
        'client', (
            SELECT to_jsonb(client)
            FROM identity.caller_clients client
            WHERE client.tenant_id = fence.tenant_id
                AND client.caller_id = fence.caller_id
                AND client.client_id = p_client_id COLLATE "C"
        ),
        'clients', COALESCE((
            SELECT jsonb_agg(to_jsonb(client) ORDER BY client.client_id COLLATE "C")
            FROM identity.caller_clients client
            WHERE client.tenant_id = fence.tenant_id
                AND client.caller_id = fence.caller_id
        ), '[]'::jsonb),
        'issuer_scopes', COALESCE((
            SELECT jsonb_agg(jsonb_build_object(
                'tenant_id', issuer_scope.tenant_id,
                'caller_id', issuer_scope.caller_id,
                'issuer', issuer_scope.issuer,
                'allowed_scopes', issuer_scope.scopes,
                'scope_digest', issuer_scope.scope_digest,
                'state', issuer_scope.state,
                'revision', issuer_scope.revision,
                'revocation_revision', issuer_scope.revocation_revision,
                'not_before', issuer_scope.not_before,
                'not_after', issuer_scope.not_after,
                'revoked_at', issuer_scope.revoked_at
            ) ORDER BY issuer_scope.issuer COLLATE "C")
            FROM identity.caller_actor_issuer_scopes issuer_scope
            WHERE issuer_scope.tenant_id = fence.tenant_id
                AND issuer_scope.caller_id = fence.caller_id
        ), '[]'::jsonb),
        'signing_keys', COALESCE((
            SELECT jsonb_agg(to_jsonb(signing_key) ORDER BY
                signing_key.issuer COLLATE "C", signing_key.key_id COLLATE "C")
            FROM identity.caller_actor_signing_keys signing_key
            WHERE signing_key.tenant_id = fence.tenant_id
                AND signing_key.caller_id = fence.caller_id
        ), '[]'::jsonb),
        'sessions', COALESCE((
            SELECT jsonb_agg(jsonb_build_object(
                'tenant_id', session.tenant_id,
                'caller_id', session.caller_id,
                'session', jsonb_build_object(
                    'issuer', session.session_issuer,
                    'id', session.session_id,
                    'epoch', session.session_epoch
                ),
                'client_id', session.client_id,
                'signing_key_issuer', session.signing_key_issuer,
                'signing_key_id', session.signing_key_id,
                'state', session.state,
                'revision', session.revision,
                'revocation_revision', session.revocation_revision,
                'not_before', session.not_before,
                'not_after', session.not_after,
                'revoked_at', session.revoked_at
            ) ORDER BY session.session_issuer COLLATE "C", session.session_id COLLATE "C")
            FROM identity.caller_actor_sessions session
            WHERE session.tenant_id = fence.tenant_id
                AND session.caller_id = fence.caller_id
        ), '[]'::jsonb),
        'delegations', COALESCE((
            SELECT jsonb_agg(jsonb_build_object(
                'tenant_id', delegation.tenant_id,
                'caller_id', delegation.caller_id,
                'grant_ref', delegation.grant_ref,
                'issuer', delegation.issuer,
                'subject', delegation.subject,
                'audience', delegation.audience,
                'client_id', delegation.client_id,
                'scope_digest', delegation.scope_digest,
                'allowed_scopes', delegation.scopes,
                'expires_at', delegation.expires_at,
                'verification_key_id', delegation.delegation_key_id,
                'verification_key_fingerprint', signing_key.key_fingerprint,
                'verification_key_revision', signing_key.revision,
                'verification_key_state', signing_key.state,
                'verification_key_not_before', signing_key.not_before,
                'verification_key_not_after', signing_key.not_after,
                'state', delegation.state,
                'revision', delegation.revision,
                'revocation_revision', delegation.revocation_revision,
                'revoked_at', delegation.revoked_at
            ) ORDER BY pg_catalog.array_position(
                p_delegation_grant_refs,
                delegation.grant_ref
            ))
            FROM identity.caller_delegations delegation
            JOIN identity.caller_actor_signing_keys signing_key
                ON signing_key.tenant_id = delegation.tenant_id
                AND signing_key.caller_id = delegation.caller_id
                AND signing_key.issuer = delegation.delegation_key_issuer
                AND signing_key.key_id = delegation.delegation_key_id
            WHERE delegation.tenant_id = fence.tenant_id
                AND delegation.caller_id = fence.caller_id
                AND delegation.grant_ref = ANY (p_delegation_grant_refs)
        ), '[]'::jsonb),
        'revoked_delegations', COALESCE((
            SELECT jsonb_agg(jsonb_build_object(
                'tenant_id', delegation.tenant_id,
                'caller_id', delegation.caller_id,
                'grant_ref', delegation.grant_ref,
                'issuer', delegation.issuer,
                'subject', delegation.subject,
                'audience', delegation.audience,
                'client_id', delegation.client_id,
                'scope_digest', delegation.scope_digest,
                'allowed_scopes', delegation.scopes,
                'expires_at', delegation.expires_at,
                'verification_key_id', delegation.delegation_key_id,
                'verification_key_fingerprint', signing_key.key_fingerprint,
                'verification_key_revision', signing_key.revision,
                'verification_key_state', signing_key.state,
                'verification_key_not_before', signing_key.not_before,
                'verification_key_not_after', signing_key.not_after,
                'state', delegation.state,
                'revision', delegation.revision,
                'revocation_revision', delegation.revocation_revision,
                'revoked_at', delegation.revoked_at
            ) ORDER BY delegation.grant_ref COLLATE "C")
            FROM identity.caller_delegations delegation
            JOIN identity.caller_actor_signing_keys signing_key
                ON signing_key.tenant_id = delegation.tenant_id
                AND signing_key.caller_id = delegation.caller_id
                AND signing_key.issuer = delegation.delegation_key_issuer
                AND signing_key.key_id = delegation.delegation_key_id
            WHERE delegation.tenant_id = fence.tenant_id
                AND delegation.caller_id = fence.caller_id
                AND delegation.state = 'REVOKED'
        ), '[]'::jsonb),
        'revocations', COALESCE((
            SELECT jsonb_agg(to_jsonb(revocation) ORDER BY
                revocation.fence_epoch, revocation.revocation_id)
            FROM identity.caller_revocations revocation
            WHERE revocation.tenant_id = fence.tenant_id
                AND revocation.caller_id = fence.caller_id
        ), '[]'::jsonb),
        'fence', jsonb_build_object(
            'fence_epoch', fence.fence_epoch,
            'last_revocation_id', fence.last_revocation_id,
            'updated_at', fence.updated_at
        )
    ) INTO v_snapshot
    FROM identity.caller_task_authorization_fences fence
    WHERE fence.tenant_id = p_tenant_id COLLATE "C"
        AND fence.caller_id = p_caller_id COLLATE "C";
    IF v_snapshot IS NULL THEN
        RAISE EXCEPTION 'identity authorization rejected' USING ERRCODE = 'T1001';
    END IF;
    RETURN v_snapshot;
END
$function$;

CREATE FUNCTION identity.guard_append_only()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $function$
BEGIN
    RAISE EXCEPTION 'identity append-only fact' USING ERRCODE = 'T1002';
END
$function$;

CREATE FUNCTION identity.guard_fact_delete()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $function$
BEGIN
    RAISE EXCEPTION 'identity facts cannot be deleted' USING ERRCODE = 'T1002';
END
$function$;

CREATE FUNCTION identity.guard_fence_update()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $function$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'identity fence cannot be deleted' USING ERRCODE = 'T1002';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.fence_epoch <> 1 OR NEW.last_revocation_id IS NOT NULL THEN
            RAISE EXCEPTION 'invalid identity fence initialization' USING ERRCODE = 'T1002';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
        OR NEW.caller_id IS DISTINCT FROM OLD.caller_id
        OR NEW.fence_epoch < OLD.fence_epoch
        OR NEW.fence_epoch > OLD.fence_epoch + 1
    THEN
        RAISE EXCEPTION 'invalid identity fence update' USING ERRCODE = 'T1002';
    END IF;
    IF NEW.fence_epoch = OLD.fence_epoch + 1 AND NOT EXISTS (
        SELECT 1 FROM identity.caller_revocations revocation
        WHERE revocation.tenant_id = NEW.tenant_id
            AND revocation.caller_id = NEW.caller_id
            AND revocation.revocation_id = NEW.last_revocation_id
            AND revocation.fence_epoch = NEW.fence_epoch
    ) THEN
        RAISE EXCEPTION 'identity fence advance requires revocation' USING ERRCODE = 'T1002';
    END IF;
    IF NEW.fence_epoch = OLD.fence_epoch
        AND NEW.last_revocation_id IS DISTINCT FROM OLD.last_revocation_id
    THEN
        RAISE EXCEPTION 'identity fence changed without epoch' USING ERRCODE = 'T1002';
    END IF;
    RETURN NEW;
END
$function$;

CREATE FUNCTION identity.guard_revisioned_fact()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $function$
DECLARE
    v_subject_kind text;
    v_subject_issuer text;
    v_subject_id text;
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
        OR NEW.caller_id IS DISTINCT FROM OLD.caller_id
        OR NEW.revision <= OLD.revision
    THEN
        RAISE EXCEPTION 'invalid identity fact revision' USING ERRCODE = 'T1002';
    END IF;
    IF OLD.state = 'REVOKED' AND NEW.state <> 'REVOKED' THEN
        RAISE EXCEPTION 'revoked identity fact is terminal' USING ERRCODE = 'T1002';
    END IF;
    IF NEW.state = 'REVOKED' AND OLD.state <> 'REVOKED' THEN
        IF TG_TABLE_NAME = 'caller_clients' THEN
            v_subject_kind := 'CALLER_CLIENT';
            v_subject_issuer := NEW.client_id;
            v_subject_id := NEW.client_id;
        ELSIF TG_TABLE_NAME = 'caller_actor_issuer_scopes' THEN
            v_subject_kind := 'ISSUER_SCOPE';
            v_subject_issuer := NEW.issuer;
            v_subject_id := NEW.issuer;
        ELSIF TG_TABLE_NAME = 'caller_actor_signing_keys' THEN
            v_subject_kind := 'SIGNING_KEY';
            v_subject_issuer := NEW.issuer;
            v_subject_id := NEW.key_id;
        ELSIF TG_TABLE_NAME = 'caller_actor_sessions' THEN
            v_subject_kind := 'SESSION';
            v_subject_issuer := NEW.session_issuer;
            v_subject_id := NEW.session_id;
        ELSE
            v_subject_kind := 'DELEGATION';
            v_subject_issuer := NEW.issuer;
            v_subject_id := NEW.grant_ref;
        END IF;
        IF NEW.revocation_revision <> NEW.revision OR NEW.revoked_at IS NULL OR NOT EXISTS (
            SELECT 1 FROM identity.caller_revocations revocation
            WHERE revocation.tenant_id = NEW.tenant_id
                AND revocation.caller_id = NEW.caller_id
                AND revocation.subject_kind = v_subject_kind COLLATE "C"
                AND revocation.subject_issuer = v_subject_issuer COLLATE "C"
                AND revocation.subject_id = v_subject_id COLLATE "C"
                AND revocation.fact_revision = NEW.revision
        ) THEN
            RAISE EXCEPTION 'revocation fact is incomplete' USING ERRCODE = 'T1002';
        END IF;
    END IF;
    RETURN NEW;
END
$function$;

CREATE FUNCTION identity.guard_key_policy()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $function$
BEGIN
    IF NEW.issuer IS DISTINCT FROM OLD.issuer
        OR NEW.key_id IS DISTINCT FROM OLD.key_id
        OR NEW.public_key IS DISTINCT FROM OLD.public_key
        OR NEW.key_fingerprint IS DISTINCT FROM OLD.key_fingerprint
        OR NEW.alg IS DISTINCT FROM OLD.alg
        OR NEW.not_before IS DISTINCT FROM OLD.not_before
        OR NEW.not_after IS DISTINCT FROM OLD.not_after
        OR NEW.allowed_client_ids IS DISTINCT FROM OLD.allowed_client_ids
        OR NEW.allowed_audiences IS DISTINCT FROM OLD.allowed_audiences
        OR NEW.allowed_workspaces IS DISTINCT FROM OLD.allowed_workspaces
        OR NEW.allowed_end_user_issuers IS DISTINCT FROM OLD.allowed_end_user_issuers
        OR NEW.allowed_agent_ids IS DISTINCT FROM OLD.allowed_agent_ids
        OR NEW.allowed_agent_scopes IS DISTINCT FROM OLD.allowed_agent_scopes
        OR NEW.allowed_session_issuers IS DISTINCT FROM OLD.allowed_session_issuers
        OR NEW.session_mode IS DISTINCT FROM OLD.session_mode
    THEN
        RAISE EXCEPTION 'identity key policy cannot be widened or rebound' USING ERRCODE = 'T1002';
    END IF;
    IF NEW.state = 'REVOKED' AND OLD.state <> 'REVOKED' AND NEW.revocation_revision = 0 THEN
        RAISE EXCEPTION 'revoked identity key is missing revision' USING ERRCODE = 'T1002';
    END IF;
    RETURN NEW;
END
$function$;

CREATE FUNCTION identity.guard_session_owner()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $function$
BEGIN
    IF NEW.session_issuer IS DISTINCT FROM OLD.session_issuer
        OR NEW.session_id IS DISTINCT FROM OLD.session_id
        OR NEW.client_id IS DISTINCT FROM OLD.client_id
    THEN
        RAISE EXCEPTION 'identity session owner cannot change' USING ERRCODE = 'T1002';
    END IF;
    RETURN NEW;
END
$function$;

CREATE FUNCTION identity.guard_delegation_owner()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $function$
BEGIN
    IF NEW.grant_ref IS DISTINCT FROM OLD.grant_ref
        OR NEW.issuer IS DISTINCT FROM OLD.issuer
        OR NEW.subject IS DISTINCT FROM OLD.subject
        OR NEW.audience IS DISTINCT FROM OLD.audience
        OR NEW.client_id IS DISTINCT FROM OLD.client_id
        OR NEW.scopes IS DISTINCT FROM OLD.scopes
        OR NEW.scope_digest IS DISTINCT FROM OLD.scope_digest
        OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
    THEN
        RAISE EXCEPTION 'identity delegation owner cannot change' USING ERRCODE = 'T1002';
    END IF;
    RETURN NEW;
END
$function$;

CREATE FUNCTION identity.guard_client_scope()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $function$
BEGIN
    IF NEW.client_id IS DISTINCT FROM OLD.client_id OR NEW.scopes IS DISTINCT FROM OLD.scopes
        OR NEW.scope_digest IS DISTINCT FROM OLD.scope_digest
    THEN
        RAISE EXCEPTION 'identity client facts cannot be rebound' USING ERRCODE = 'T1002';
    END IF;
    RETURN NEW;
END
$function$;

CREATE FUNCTION identity.guard_issuer_scope()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $function$
BEGIN
    IF NEW.issuer IS DISTINCT FROM OLD.issuer
        OR NEW.scopes IS DISTINCT FROM OLD.scopes
        OR NEW.scope_digest IS DISTINCT FROM OLD.scope_digest
    THEN
        RAISE EXCEPTION 'identity issuer facts cannot be rebound' USING ERRCODE = 'T1002';
    END IF;
    RETURN NEW;
END
$function$;

CREATE TRIGGER append_only
    BEFORE UPDATE OR DELETE ON identity.caller_revocations
    FOR EACH ROW EXECUTE FUNCTION identity.guard_append_only();
CREATE TRIGGER append_only
    BEFORE UPDATE OR DELETE ON identity.identity_security_audit
    FOR EACH ROW EXECUTE FUNCTION identity.guard_append_only();

CREATE TRIGGER no_delete
    BEFORE DELETE ON identity.caller_clients
    FOR EACH ROW EXECUTE FUNCTION identity.guard_fact_delete();
CREATE TRIGGER no_delete
    BEFORE DELETE ON identity.caller_actor_issuer_scopes
    FOR EACH ROW EXECUTE FUNCTION identity.guard_fact_delete();
CREATE TRIGGER no_delete
    BEFORE DELETE ON identity.caller_actor_signing_keys
    FOR EACH ROW EXECUTE FUNCTION identity.guard_fact_delete();
CREATE TRIGGER no_delete
    BEFORE DELETE ON identity.caller_actor_sessions
    FOR EACH ROW EXECUTE FUNCTION identity.guard_fact_delete();
CREATE TRIGGER no_delete
    BEFORE DELETE ON identity.caller_delegations
    FOR EACH ROW EXECUTE FUNCTION identity.guard_fact_delete();
CREATE TRIGGER guard_fence
    BEFORE INSERT OR UPDATE OR DELETE ON identity.caller_task_authorization_fences
    FOR EACH ROW EXECUTE FUNCTION identity.guard_fence_update();

CREATE TRIGGER revisioned_fact
    BEFORE UPDATE ON identity.caller_clients
    FOR EACH ROW EXECUTE FUNCTION identity.guard_revisioned_fact();
CREATE TRIGGER revisioned_fact
    BEFORE UPDATE ON identity.caller_actor_issuer_scopes
    FOR EACH ROW EXECUTE FUNCTION identity.guard_revisioned_fact();
CREATE TRIGGER revisioned_fact
    BEFORE UPDATE ON identity.caller_actor_signing_keys
    FOR EACH ROW EXECUTE FUNCTION identity.guard_revisioned_fact();
CREATE TRIGGER revisioned_fact
    BEFORE UPDATE ON identity.caller_actor_sessions
    FOR EACH ROW EXECUTE FUNCTION identity.guard_revisioned_fact();
CREATE TRIGGER revisioned_fact
    BEFORE UPDATE ON identity.caller_delegations
    FOR EACH ROW EXECUTE FUNCTION identity.guard_revisioned_fact();

CREATE TRIGGER key_policy
    BEFORE UPDATE ON identity.caller_actor_signing_keys
    FOR EACH ROW EXECUTE FUNCTION identity.guard_key_policy();
CREATE TRIGGER session_owner
    BEFORE UPDATE ON identity.caller_actor_sessions
    FOR EACH ROW EXECUTE FUNCTION identity.guard_session_owner();
CREATE TRIGGER delegation_owner
    BEFORE UPDATE ON identity.caller_delegations
    FOR EACH ROW EXECUTE FUNCTION identity.guard_delegation_owner();
CREATE TRIGGER client_facts
    BEFORE UPDATE ON identity.caller_clients
    FOR EACH ROW EXECUTE FUNCTION identity.guard_client_scope();
CREATE TRIGGER issuer_facts
    BEFORE UPDATE ON identity.caller_actor_issuer_scopes
    FOR EACH ROW EXECUTE FUNCTION identity.guard_issuer_scope();

REVOKE ALL ON SCHEMA identity FROM PUBLIC;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA identity FROM PUBLIC;
GRANT USAGE ON SCHEMA identity TO identity_app;
GRANT EXECUTE ON FUNCTION identity.register_client(
    text, text, text, text[], text, uuid, text
) TO identity_app;
GRANT EXECUTE ON FUNCTION identity.register_issuer_scope(
    text, text, text, text[], text, timestamptz, timestamptz, uuid, text
) TO identity_app;
GRANT EXECUTE ON FUNCTION identity.rotate_issuer_scope(
    text, text, text, text[], text, timestamptz, timestamptz, uuid, text
) TO identity_app;
GRANT EXECUTE ON FUNCTION identity.register_signing_key(
    text, text, text, text, text, text, text, text[], text[], text[], text[],
    text[], text[], text[], text, timestamptz, timestamptz, uuid, text
) TO identity_app;
GRANT EXECUTE ON FUNCTION identity.retire_signing_key(
    text, text, text, text, uuid, text
) TO identity_app;
GRANT EXECUTE ON FUNCTION identity.register_session(
    text, text, text, text, text, text, text, text, timestamptz, timestamptz, uuid, text
) TO identity_app;
GRANT EXECUTE ON FUNCTION identity.rotate_session(
    text, text, text, text, text, text, text, text, timestamptz, timestamptz, uuid, text
) TO identity_app;
GRANT EXECUTE ON FUNCTION identity.register_delegation(
    text, text, text, text, text, text, text, text[], text, text, text, text,
    timestamptz, uuid, text
) TO identity_app;
GRANT EXECUTE ON FUNCTION identity.rotate_delegation_key(
    text, text, text, text, text, text, uuid, text
) TO identity_app;
GRANT EXECUTE ON FUNCTION identity.revoke_identity_fact(
    text, text, text, text, text, text, uuid, text
) TO identity_app;
GRANT EXECUTE ON FUNCTION identity.get_current_snapshot(text, text, text, text[])
    TO identity_app;
