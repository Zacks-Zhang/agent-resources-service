-- ARS plugin trust registry, signed view, revocation index, event, and audit facts.

CREATE FUNCTION plugin_trust.configured_setting(p_name text)
RETURNS text LANGUAGE sql STABLE SET search_path = '' AS $function$
    SELECT CASE
        WHEN pg_catalog.current_setting(p_name, true) = '' THEN NULL
        ELSE pg_catalog.current_setting(p_name, true)
    END;
$function$;

CREATE FUNCTION plugin_trust.scope_identity_valid(
    p_scope_type text,
    p_scope_id text,
    p_owner_tenant_id text
)
RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path = '' AS $function$
    SELECT p_scope_type = 'SYSTEM'
            AND p_scope_id = 'SYSTEM'
            AND p_owner_tenant_id = 'SYSTEM'
        OR p_scope_type = 'TENANT'
            AND p_scope_id = p_owner_tenant_id
        OR p_scope_type = 'CALLER';
$function$;

CREATE FUNCTION plugin_trust.scope_visible(
    p_scope_type text,
    p_scope_id text,
    p_owner_tenant_id text
)
RETURNS boolean LANGUAGE sql STABLE SET search_path = '' AS $function$
    SELECT plugin_trust.configured_setting('app.tenant_id') IS NOT NULL
        AND plugin_trust.configured_setting('app.caller_id') IS NOT NULL
        AND plugin_trust.scope_identity_valid(p_scope_type, p_scope_id, p_owner_tenant_id)
        AND (
            p_scope_type = 'SYSTEM'
            OR p_scope_type = 'TENANT'
                AND p_scope_id = plugin_trust.configured_setting('app.tenant_id')
                AND p_owner_tenant_id = plugin_trust.configured_setting('app.tenant_id')
            OR p_scope_type = 'CALLER'
                AND p_owner_tenant_id = plugin_trust.configured_setting('app.tenant_id')
                AND p_scope_id = plugin_trust.configured_setting('app.caller_id')
        );
$function$;

CREATE FUNCTION plugin_trust.scope_writable(
    p_scope_type text,
    p_scope_id text,
    p_owner_tenant_id text
)
RETURNS boolean LANGUAGE sql STABLE SET search_path = '' AS $function$
    SELECT plugin_trust.scope_identity_valid(p_scope_type, p_scope_id, p_owner_tenant_id)
        AND CASE p_scope_type
        WHEN 'SYSTEM' THEN
            p_scope_id = 'SYSTEM'
            AND p_owner_tenant_id = 'SYSTEM'
            AND plugin_trust.configured_setting('app.tenant_id') = 'SYSTEM'
            AND plugin_trust.configured_setting('app.caller_id') = 'SYSTEM'
        WHEN 'TENANT' THEN
            p_owner_tenant_id = plugin_trust.configured_setting('app.tenant_id')
            AND p_scope_id = plugin_trust.configured_setting('app.tenant_id')
            AND plugin_trust.configured_setting('app.caller_id') = '*'
        WHEN 'CALLER' THEN
            p_owner_tenant_id = plugin_trust.configured_setting('app.tenant_id')
            AND p_scope_id = plugin_trust.configured_setting('app.caller_id')
        ELSE false
    END;
$function$;

CREATE FUNCTION plugin_trust.is_digest(p_value text)
RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path = '' AS $function$
    SELECT p_value IS NOT NULL AND (p_value COLLATE "C") ~ '^sha256:[0-9a-f]{64}$';
$function$;

CREATE TABLE plugin_trust.registry_heads (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    view_revision bigint NOT NULL DEFAULT 0 CHECK (view_revision >= 0)
);
INSERT INTO plugin_trust.registry_heads (singleton, view_revision) VALUES (true, 0);

CREATE TABLE plugin_trust.scope_heads (
    scope_type text COLLATE "C" NOT NULL CHECK (scope_type IN ('SYSTEM', 'TENANT', 'CALLER')),
    scope_id text COLLATE "C" NOT NULL CHECK (scope_id <> ''),
    owner_tenant_id text COLLATE "C" NOT NULL CHECK (owner_tenant_id <> ''),
    trust_seq bigint NOT NULL DEFAULT 0 CHECK (trust_seq >= 0),
    CONSTRAINT scope_identity_canonical CHECK (
        plugin_trust.scope_identity_valid(scope_type, scope_id, owner_tenant_id)
    ),
    PRIMARY KEY (scope_type, scope_id, owner_tenant_id)
);

CREATE TABLE plugin_trust.anchor_identities (
    anchor_id text COLLATE "C" NOT NULL CHECK (anchor_id <> ''),
    scope_type text COLLATE "C" NOT NULL CHECK (scope_type IN ('SYSTEM', 'TENANT', 'CALLER')),
    scope_id text COLLATE "C" NOT NULL CHECK (scope_id <> ''),
    owner_tenant_id text COLLATE "C" NOT NULL CHECK (owner_tenant_id <> ''),
    kind text COLLATE "C" NOT NULL CHECK (kind IN ('ROOT', 'SIGNING_KEY')),
    public_key_fingerprint text COLLATE "C" NOT NULL CHECK (
        plugin_trust.is_digest(public_key_fingerprint)
    ),
    parent_anchor_id text COLLATE "C",
    not_before timestamptz NOT NULL,
    not_after timestamptz NOT NULL,
    CHECK (not_before < not_after),
    CHECK (kind = 'ROOT' AND scope_type = 'SYSTEM' AND parent_anchor_id IS NULL
        OR kind = 'SIGNING_KEY' AND parent_anchor_id IS NOT NULL),
    CONSTRAINT scope_identity_canonical CHECK (
        plugin_trust.scope_identity_valid(scope_type, scope_id, owner_tenant_id)
    ),
    CONSTRAINT anchor_identity_scope_fk FOREIGN KEY (
        scope_type, scope_id, owner_tenant_id
    ) REFERENCES plugin_trust.scope_heads (scope_type, scope_id, owner_tenant_id),
    PRIMARY KEY (owner_tenant_id, scope_type, scope_id, anchor_id)
);
CREATE INDEX anchor_identity_lookup
    ON plugin_trust.anchor_identities (owner_tenant_id, anchor_id);

CREATE TABLE plugin_trust.request_receipts (
    request_id text COLLATE "C" NOT NULL CHECK (request_id <> ''),
    scope_type text COLLATE "C" NOT NULL CHECK (scope_type IN ('SYSTEM', 'TENANT', 'CALLER')),
    scope_id text COLLATE "C" NOT NULL CHECK (scope_id <> ''),
    owner_tenant_id text COLLATE "C" NOT NULL CHECK (owner_tenant_id <> ''),
    operation text COLLATE "C" NOT NULL CHECK (operation IN ('ANCHOR', 'POLICY', 'REVOCATION')),
    payload_digest text COLLATE "C" NOT NULL CHECK (plugin_trust.is_digest(payload_digest)),
    event_id text COLLATE "C" NOT NULL,
    trust_seq bigint NOT NULL CHECK (trust_seq >= 1),
    view_revision bigint NOT NULL CHECK (view_revision >= 1),
    result_source text COLLATE "C" NOT NULL,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (owner_tenant_id, request_id),
    CONSTRAINT scope_identity_canonical CHECK (
        plugin_trust.scope_identity_valid(scope_type, scope_id, owner_tenant_id)
    )
);

CREATE TABLE plugin_trust.policies (
    record_revision bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    policy_id text COLLATE "C" NOT NULL CHECK (policy_id <> ''),
    policy_version bigint NOT NULL CHECK (policy_version BETWEEN 1 AND 9007199254740991),
    scope_type text COLLATE "C" NOT NULL CHECK (scope_type IN ('SYSTEM', 'TENANT', 'CALLER')),
    scope_id text COLLATE "C" NOT NULL CHECK (scope_id <> ''),
    owner_tenant_id text COLLATE "C" NOT NULL CHECK (owner_tenant_id <> ''),
    trust_seq bigint NOT NULL CHECK (trust_seq >= 1),
    status text COLLATE "C" NOT NULL CHECK (status IN ('ACTIVE', 'SUSPENDED', 'WITHDRAWN')),
    minimum_trust_level text COLLATE "C" NOT NULL CHECK (
        minimum_trust_level IN ('BUILTIN', 'REVIEWED_TRUSTED', 'UNTRUSTED')
    ),
    signer_anchor_id text COLLATE "C" NOT NULL CHECK (signer_anchor_id <> ''),
    policy_digest text COLLATE "C" NOT NULL CHECK (plugin_trust.is_digest(policy_digest)),
    policy_signature text COLLATE "C" NOT NULL CHECK (
        policy_signature ~ '^[A-Za-z0-9_-]+[.][A-Za-z0-9_-]+[.][A-Za-z0-9_-]+$'
    ),
    view_revision bigint NOT NULL CHECK (view_revision >= 1),
    payload_source text COLLATE "C" NOT NULL,
    payload_jcs bytea NOT NULL,
    payload_hash text COLLATE "C" NOT NULL CHECK (plugin_trust.is_digest(payload_hash)),
    created_at timestamptz NOT NULL,
    UNIQUE (scope_type, scope_id, owner_tenant_id, policy_id, policy_version),
    UNIQUE (scope_type, scope_id, owner_tenant_id, trust_seq),
    CONSTRAINT scope_identity_canonical CHECK (
        plugin_trust.scope_identity_valid(scope_type, scope_id, owner_tenant_id)
    ),
    CONSTRAINT policy_scope_fk FOREIGN KEY (scope_type, scope_id, owner_tenant_id)
        REFERENCES plugin_trust.scope_heads (scope_type, scope_id, owner_tenant_id)
);

CREATE TABLE plugin_trust.anchors (
    record_revision bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    anchor_id text COLLATE "C" NOT NULL CHECK (anchor_id <> ''),
    scope_type text COLLATE "C" NOT NULL CHECK (scope_type IN ('SYSTEM', 'TENANT', 'CALLER')),
    scope_id text COLLATE "C" NOT NULL CHECK (scope_id <> ''),
    owner_tenant_id text COLLATE "C" NOT NULL CHECK (owner_tenant_id <> ''),
    kind text COLLATE "C" NOT NULL CHECK (kind IN ('ROOT', 'SIGNING_KEY')),
    public_key_fingerprint text COLLATE "C" NOT NULL CHECK (
        plugin_trust.is_digest(public_key_fingerprint)
    ),
    parent_anchor_id text COLLATE "C",
    state text COLLATE "C" NOT NULL CHECK (
        state IN ('STAGED', 'ACTIVE', 'RETIRING', 'REVOKED', 'EXPIRED')
    ),
    not_before timestamptz NOT NULL,
    not_after timestamptz NOT NULL,
    retire_at timestamptz,
    revocation_id text COLLATE "C",
    trust_seq bigint NOT NULL CHECK (trust_seq >= 1),
    view_revision bigint NOT NULL CHECK (view_revision >= 1),
    payload_source text COLLATE "C" NOT NULL,
    payload_jcs bytea NOT NULL,
    payload_hash text COLLATE "C" NOT NULL CHECK (plugin_trust.is_digest(payload_hash)),
    created_at timestamptz NOT NULL,
    CHECK (not_before < not_after),
    CHECK (kind = 'ROOT' AND scope_type = 'SYSTEM' AND parent_anchor_id IS NULL
        OR kind = 'SIGNING_KEY' AND parent_anchor_id IS NOT NULL),
    CHECK (state = 'RETIRING' AND retire_at IS NOT NULL
        OR state <> 'RETIRING'),
    CHECK (state = 'REVOKED' AND revocation_id IS NOT NULL
        OR state <> 'REVOKED' AND revocation_id IS NULL),
    UNIQUE (scope_type, scope_id, owner_tenant_id, trust_seq),
    CONSTRAINT scope_identity_canonical CHECK (
        plugin_trust.scope_identity_valid(scope_type, scope_id, owner_tenant_id)
    ),
    CONSTRAINT anchor_scope_fk FOREIGN KEY (scope_type, scope_id, owner_tenant_id)
        REFERENCES plugin_trust.scope_heads (scope_type, scope_id, owner_tenant_id),
    CONSTRAINT anchor_state_identity_fk FOREIGN KEY (
        owner_tenant_id, scope_type, scope_id, anchor_id
    ) REFERENCES plugin_trust.anchor_identities (
        owner_tenant_id, scope_type, scope_id, anchor_id
    )
);

CREATE TABLE plugin_trust.revocations (
    revocation_id text COLLATE "C" NOT NULL CHECK (revocation_id <> ''),
    scope_type text COLLATE "C" NOT NULL CHECK (scope_type IN ('SYSTEM', 'TENANT', 'CALLER')),
    scope_id text COLLATE "C" NOT NULL CHECK (scope_id <> ''),
    owner_tenant_id text COLLATE "C" NOT NULL CHECK (owner_tenant_id <> ''),
    subject_type text COLLATE "C" NOT NULL CHECK (
        subject_type IN ('ARTIFACT', 'SIGNING_KEY', 'TRUST_ROOT', 'POLICY')
    ),
    subject_id text COLLATE "C" NOT NULL CHECK (subject_id <> ''),
    plugin_id text COLLATE "C",
    artifact_digest text COLLATE "C",
    anchor_fingerprint text COLLATE "C",
    reason text COLLATE "C" NOT NULL CHECK (reason IN (
        'ARTIFACT_COMPROMISE', 'KEY_COMPROMISE', 'ROOT_COMPROMISE',
        'POLICY_WITHDRAWAL', 'SUPPLY_CHAIN_VIOLATION', 'LEGAL_TAKEDOWN'
    )),
    evidence_ref text COLLATE "C" NOT NULL CHECK (evidence_ref <> ''),
    recorded_at timestamptz NOT NULL,
    effective_at timestamptz NOT NULL,
    trust_seq bigint NOT NULL CHECK (trust_seq >= 1),
    trust_view_revision bigint NOT NULL CHECK (trust_view_revision >= 1),
    request_id text COLLATE "C" NOT NULL CHECK (request_id <> ''),
    created_by text COLLATE "C" NOT NULL CHECK (created_by <> ''),
    payload_source text COLLATE "C" NOT NULL,
    payload_jcs bytea NOT NULL,
    payload_hash text COLLATE "C" NOT NULL CHECK (plugin_trust.is_digest(payload_hash)),
    CHECK (subject_type = 'ARTIFACT'
        AND plugin_id IS NOT NULL AND plugin_id <> ''
        AND plugin_trust.is_digest(artifact_digest)
        AND anchor_fingerprint IS NULL
        OR subject_type IN ('SIGNING_KEY', 'TRUST_ROOT')
        AND plugin_id IS NULL AND artifact_digest IS NULL
        AND plugin_trust.is_digest(anchor_fingerprint)
        OR subject_type = 'POLICY'
        AND plugin_id IS NULL AND artifact_digest IS NULL AND anchor_fingerprint IS NULL),
    UNIQUE (scope_type, scope_id, owner_tenant_id, trust_seq),
    PRIMARY KEY (owner_tenant_id, scope_type, scope_id, revocation_id),
    UNIQUE (
        owner_tenant_id, scope_type, scope_id, revocation_id, trust_seq
    ),
    CONSTRAINT scope_identity_canonical CHECK (
        plugin_trust.scope_identity_valid(scope_type, scope_id, owner_tenant_id)
    ),
    CONSTRAINT revocation_scope_fk FOREIGN KEY (scope_type, scope_id, owner_tenant_id)
        REFERENCES plugin_trust.scope_heads (scope_type, scope_id, owner_tenant_id)
);
CREATE INDEX revocation_identity_lookup
    ON plugin_trust.revocations (owner_tenant_id, revocation_id);

CREATE TABLE plugin_trust.events (
    scope_type text COLLATE "C" NOT NULL CHECK (scope_type IN ('SYSTEM', 'TENANT', 'CALLER')),
    scope_id text COLLATE "C" NOT NULL CHECK (scope_id <> ''),
    owner_tenant_id text COLLATE "C" NOT NULL CHECK (owner_tenant_id <> ''),
    trust_seq bigint NOT NULL CHECK (trust_seq >= 1),
    event_id text COLLATE "C" NOT NULL CHECK (event_id <> ''),
    trust_view_revision bigint NOT NULL CHECK (trust_view_revision >= 1),
    subject_type text COLLATE "C" NOT NULL CHECK (
        subject_type IN ('ARTIFACT', 'SIGNING_KEY', 'TRUST_ROOT', 'POLICY')
    ),
    subject_id text COLLATE "C" NOT NULL CHECK (subject_id <> ''),
    reason text COLLATE "C" NOT NULL CHECK (reason <> ''),
    effective_at timestamptz NOT NULL,
    evidence_ref text COLLATE "C" NOT NULL CHECK (evidence_ref <> ''),
    payload_source text COLLATE "C" NOT NULL,
    payload_jcs bytea NOT NULL,
    payload_hash text COLLATE "C" NOT NULL CHECK (plugin_trust.is_digest(payload_hash)),
    PRIMARY KEY (scope_type, scope_id, owner_tenant_id, trust_seq),
    UNIQUE (event_id),
    CONSTRAINT scope_identity_canonical CHECK (
        plugin_trust.scope_identity_valid(scope_type, scope_id, owner_tenant_id)
    ),
    UNIQUE (scope_type, scope_id, owner_tenant_id, trust_seq, event_id),
    CONSTRAINT event_scope_fk FOREIGN KEY (scope_type, scope_id, owner_tenant_id)
        REFERENCES plugin_trust.scope_heads (scope_type, scope_id, owner_tenant_id)
);

CREATE TABLE plugin_trust.view_revisions (
    view_revision bigint NOT NULL CHECK (view_revision >= 1),
    owner_tenant_id text COLLATE "C" NOT NULL CHECK (owner_tenant_id <> ''),
    PRIMARY KEY (view_revision, owner_tenant_id)
);

ALTER TABLE plugin_trust.request_receipts
ADD CONSTRAINT request_receipt_event_fk FOREIGN KEY (
    scope_type, scope_id, owner_tenant_id, trust_seq, event_id
) REFERENCES plugin_trust.events (
    scope_type, scope_id, owner_tenant_id, trust_seq, event_id
);

CREATE TABLE plugin_trust.audit_records (
    audit_id text COLLATE "C" PRIMARY KEY,
    request_id text COLLATE "C" NOT NULL,
    scope_type text COLLATE "C" NOT NULL,
    scope_id text COLLATE "C" NOT NULL,
    owner_tenant_id text COLLATE "C" NOT NULL,
    trust_seq bigint NOT NULL CHECK (trust_seq >= 1),
    trust_view_revision bigint NOT NULL CHECK (trust_view_revision >= 1),
    event_id text COLLATE "C" NOT NULL,
    actor_id text COLLATE "C" NOT NULL CHECK (actor_id <> ''),
    action text COLLATE "C" NOT NULL,
    request_digest text COLLATE "C" NOT NULL CHECK (plugin_trust.is_digest(request_digest)),
    occurred_at timestamptz NOT NULL,
    CONSTRAINT scope_identity_canonical CHECK (
        plugin_trust.scope_identity_valid(scope_type, scope_id, owner_tenant_id)
    ),
    CONSTRAINT audit_source_event_fk FOREIGN KEY (
        scope_type, scope_id, owner_tenant_id, trust_seq, event_id
    ) REFERENCES plugin_trust.events (
        scope_type, scope_id, owner_tenant_id, trust_seq, event_id
    )
);

CREATE TABLE plugin_trust.outbox (
    event_id text COLLATE "C" PRIMARY KEY,
    scope_type text COLLATE "C" NOT NULL,
    scope_id text COLLATE "C" NOT NULL,
    owner_tenant_id text COLLATE "C" NOT NULL,
    trust_seq bigint NOT NULL CHECK (trust_seq >= 1),
    lease_owner text COLLATE "C",
    lease_epoch bigint NOT NULL DEFAULT 0 CHECK (lease_epoch >= 0),
    lease_expires_at timestamptz,
    published_at timestamptz,
    CONSTRAINT scope_identity_canonical CHECK (
        plugin_trust.scope_identity_valid(scope_type, scope_id, owner_tenant_id)
    ),
    CONSTRAINT outbox_source_event_fk FOREIGN KEY (
        scope_type, scope_id, owner_tenant_id, trust_seq, event_id
    ) REFERENCES plugin_trust.events (
        scope_type, scope_id, owner_tenant_id, trust_seq, event_id
    )
);

CREATE TABLE plugin_trust.revocation_sets (
    set_digest text COLLATE "C" PRIMARY KEY CHECK (plugin_trust.is_digest(set_digest)),
    created_at timestamptz NOT NULL
);

CREATE TABLE plugin_trust.revocation_set_memberships (
    owner_tenant_id text COLLATE "C" NOT NULL CHECK (owner_tenant_id <> ''),
    set_digest text COLLATE "C" NOT NULL CHECK (plugin_trust.is_digest(set_digest)),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (owner_tenant_id, set_digest),
    CONSTRAINT revocation_membership_set_fk FOREIGN KEY (set_digest)
        REFERENCES plugin_trust.revocation_sets (set_digest)
);
CREATE INDEX revocation_membership_set_lookup
    ON plugin_trust.revocation_set_memberships (set_digest);

CREATE TABLE plugin_trust.revocation_indexes (
    index_digest text COLLATE "C" PRIMARY KEY CHECK (plugin_trust.is_digest(index_digest)),
    index_ref text COLLATE "C" NOT NULL,
    view_revision bigint NOT NULL CHECK (view_revision >= 1),
    set_digest text COLLATE "C" NOT NULL CHECK (plugin_trust.is_digest(set_digest)),
    payload_source text COLLATE "C" NOT NULL,
    payload_jcs bytea NOT NULL,
    payload_hash text COLLATE "C" NOT NULL CHECK (plugin_trust.is_digest(payload_hash)),
    created_at timestamptz NOT NULL,
    UNIQUE (index_digest, index_ref),
    CONSTRAINT revocation_index_set_fk FOREIGN KEY (set_digest)
        REFERENCES plugin_trust.revocation_sets (set_digest)
);
CREATE INDEX revocation_index_set_lookup
    ON plugin_trust.revocation_indexes (set_digest);

CREATE TABLE plugin_trust.views (
    view_revision bigint NOT NULL CHECK (view_revision >= 1),
    context_scope_type text COLLATE "C" NOT NULL CHECK (
        context_scope_type IN ('SYSTEM', 'TENANT', 'CALLER')
    ),
    context_scope_id text COLLATE "C" NOT NULL,
    owner_tenant_id text COLLATE "C" NOT NULL,
    payload_source text COLLATE "C" NOT NULL,
    payload_jcs bytea NOT NULL,
    payload_hash text COLLATE "C" NOT NULL CHECK (plugin_trust.is_digest(payload_hash)),
    revocation_index_ref text COLLATE "C" NOT NULL,
    revocation_index_digest text COLLATE "C" NOT NULL CHECK (
        plugin_trust.is_digest(revocation_index_digest)
    ),
    registry_signature text COLLATE "C" NOT NULL,
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (view_revision, context_scope_type, context_scope_id, owner_tenant_id),
    CONSTRAINT scope_identity_canonical CHECK (
        plugin_trust.scope_identity_valid(
            context_scope_type, context_scope_id, owner_tenant_id
        )
    ),
    CONSTRAINT views_revision_fk FOREIGN KEY (view_revision, owner_tenant_id)
        REFERENCES plugin_trust.view_revisions (view_revision, owner_tenant_id),
    CONSTRAINT revocation_index_view_fk FOREIGN KEY (
        revocation_index_digest, revocation_index_ref
    ) REFERENCES plugin_trust.revocation_indexes (index_digest, index_ref)
);
CREATE INDEX views_context_lookup ON plugin_trust.views (
    context_scope_type, context_scope_id, owner_tenant_id, view_revision DESC
);
CREATE INDEX views_revocation_index_lookup
    ON plugin_trust.views (revocation_index_digest);

CREATE TABLE plugin_trust.revocation_index_entries (
    owner_tenant_id text COLLATE "C" NOT NULL CHECK (owner_tenant_id <> ''),
    set_digest text COLLATE "C" NOT NULL CHECK (plugin_trust.is_digest(set_digest)),
    revocation_id text COLLATE "C" NOT NULL,
    scope_type text COLLATE "C" NOT NULL,
    scope_id text COLLATE "C" NOT NULL,
    subject_type text COLLATE "C" NOT NULL,
    subject_id text COLLATE "C" NOT NULL,
    plugin_id text COLLATE "C",
    artifact_digest text COLLATE "C",
    anchor_fingerprint text COLLATE "C",
    effective_at timestamptz NOT NULL,
    fact_owner_tenant_id text COLLATE "C" NOT NULL,
    trust_seq bigint NOT NULL,
    PRIMARY KEY (
        owner_tenant_id, set_digest, fact_owner_tenant_id,
        scope_type, scope_id, revocation_id
    ),
    CHECK (
        fact_owner_tenant_id = 'SYSTEM'
        OR owner_tenant_id = fact_owner_tenant_id
    ),
    CONSTRAINT fact_scope_identity_canonical CHECK (
        plugin_trust.scope_identity_valid(
            scope_type, scope_id, fact_owner_tenant_id
        )
    ),
    CONSTRAINT revocation_entry_membership_fk FOREIGN KEY (
        owner_tenant_id, set_digest
    ) REFERENCES plugin_trust.revocation_set_memberships (
        owner_tenant_id, set_digest
    ),
    CONSTRAINT revocation_index_revocation_fk FOREIGN KEY (
        fact_owner_tenant_id, scope_type, scope_id, revocation_id, trust_seq
    ) REFERENCES plugin_trust.revocations (
        owner_tenant_id, scope_type, scope_id, revocation_id, trust_seq
    )
);

CREATE TABLE plugin_trust.consumer_cursors (
    consumer_name text COLLATE "C" NOT NULL,
    scope_type text COLLATE "C" NOT NULL,
    scope_id text COLLATE "C" NOT NULL,
    owner_tenant_id text COLLATE "C" NOT NULL,
    last_applied_seq bigint NOT NULL DEFAULT 0 CHECK (last_applied_seq >= 0),
    PRIMARY KEY (consumer_name, scope_type, scope_id, owner_tenant_id),
    CONSTRAINT scope_identity_canonical CHECK (
        plugin_trust.scope_identity_valid(scope_type, scope_id, owner_tenant_id)
    ),
    CONSTRAINT consumer_cursor_scope_fk FOREIGN KEY (scope_type, scope_id, owner_tenant_id)
        REFERENCES plugin_trust.scope_heads (scope_type, scope_id, owner_tenant_id)
);

CREATE TABLE plugin_trust.consumer_inbox (
    consumer_name text COLLATE "C" NOT NULL,
    scope_type text COLLATE "C" NOT NULL,
    scope_id text COLLATE "C" NOT NULL,
    owner_tenant_id text COLLATE "C" NOT NULL,
    trust_seq bigint NOT NULL,
    event_id text COLLATE "C" NOT NULL,
    payload_hash text COLLATE "C" NOT NULL CHECK (plugin_trust.is_digest(payload_hash)),
    PRIMARY KEY (consumer_name, scope_type, scope_id, owner_tenant_id, trust_seq),
    UNIQUE (consumer_name, owner_tenant_id, event_id),
    CONSTRAINT scope_identity_canonical CHECK (
        plugin_trust.scope_identity_valid(scope_type, scope_id, owner_tenant_id)
    ),
    CONSTRAINT consumer_inbox_cursor_fk FOREIGN KEY (
        consumer_name, scope_type, scope_id, owner_tenant_id
    ) REFERENCES plugin_trust.consumer_cursors (
        consumer_name, scope_type, scope_id, owner_tenant_id
    ),
    CONSTRAINT consumer_inbox_event_fk FOREIGN KEY (
        scope_type, scope_id, owner_tenant_id, trust_seq, event_id
    ) REFERENCES plugin_trust.events (
        scope_type, scope_id, owner_tenant_id, trust_seq, event_id
    )
);

CREATE TABLE plugin_trust.consumer_gaps (
    consumer_name text COLLATE "C" NOT NULL,
    scope_type text COLLATE "C" NOT NULL,
    scope_id text COLLATE "C" NOT NULL,
    owner_tenant_id text COLLATE "C" NOT NULL,
    observed_seq bigint NOT NULL,
    expected_seq bigint NOT NULL,
    event_id text COLLATE "C" NOT NULL,
    payload_hash text COLLATE "C" NOT NULL CHECK (plugin_trust.is_digest(payload_hash)),
    PRIMARY KEY (consumer_name, scope_type, scope_id, owner_tenant_id, observed_seq),
    CONSTRAINT scope_identity_canonical CHECK (
        plugin_trust.scope_identity_valid(scope_type, scope_id, owner_tenant_id)
    ),
    CONSTRAINT consumer_gap_cursor_fk FOREIGN KEY (
        consumer_name, scope_type, scope_id, owner_tenant_id
    ) REFERENCES plugin_trust.consumer_cursors (
        consumer_name, scope_type, scope_id, owner_tenant_id
    ),
    CONSTRAINT consumer_gap_event_fk FOREIGN KEY (
        scope_type, scope_id, owner_tenant_id, observed_seq, event_id
    ) REFERENCES plugin_trust.events (
        scope_type, scope_id, owner_tenant_id, trust_seq, event_id
    )
);

CREATE TABLE plugin_trust.consumer_conflicts (
    consumer_name text COLLATE "C" NOT NULL,
    scope_type text COLLATE "C" NOT NULL,
    scope_id text COLLATE "C" NOT NULL,
    owner_tenant_id text COLLATE "C" NOT NULL,
    observed_seq bigint NOT NULL,
    event_id text COLLATE "C" NOT NULL,
    payload_hash text COLLATE "C" NOT NULL CHECK (plugin_trust.is_digest(payload_hash)),
    reason_code text COLLATE "C" NOT NULL,
    PRIMARY KEY (consumer_name, scope_type, scope_id, owner_tenant_id, observed_seq),
    CONSTRAINT scope_identity_canonical CHECK (
        plugin_trust.scope_identity_valid(scope_type, scope_id, owner_tenant_id)
    ),
    CONSTRAINT consumer_conflict_cursor_fk FOREIGN KEY (
        consumer_name, scope_type, scope_id, owner_tenant_id
    ) REFERENCES plugin_trust.consumer_cursors (
        consumer_name, scope_type, scope_id, owner_tenant_id
    ),
    CONSTRAINT consumer_conflict_event_fk FOREIGN KEY (
        scope_type, scope_id, owner_tenant_id, observed_seq, event_id
    ) REFERENCES plugin_trust.events (
        scope_type, scope_id, owner_tenant_id, trust_seq, event_id
    )
);

DO $roles$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'plugin_trust_app') THEN
        RAISE EXCEPTION 'plugin_trust_app role must be provisioned before migration';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'plugin_trust_admin') THEN
        RAISE EXCEPTION 'plugin_trust_admin role must be provisioned before migration';
    END IF;
END;
$roles$;

DO $rls$
DECLARE
    table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'scope_heads', 'anchor_identities', 'request_receipts', 'policies', 'anchors', 'revocations',
        'events', 'audit_records', 'outbox', 'consumer_cursors', 'consumer_inbox',
        'consumer_gaps', 'consumer_conflicts'
    ]
    LOOP
        EXECUTE pg_catalog.format(
            'ALTER TABLE plugin_trust.%I ENABLE ROW LEVEL SECURITY', table_name
        );
        EXECUTE pg_catalog.format(
            'ALTER TABLE plugin_trust.%I FORCE ROW LEVEL SECURITY', table_name
        );
        EXECUTE pg_catalog.format(
            'CREATE POLICY caller_isolation ON plugin_trust.%I FOR ALL TO plugin_trust_admin '
            'USING (plugin_trust.scope_visible(scope_type, scope_id, owner_tenant_id)) '
            'WITH CHECK (plugin_trust.scope_writable(scope_type, scope_id, owner_tenant_id))',
            table_name
        );
        EXECUTE pg_catalog.format(
            'CREATE POLICY caller_read ON plugin_trust.%I FOR SELECT TO plugin_trust_app '
            'USING (plugin_trust.scope_visible(scope_type, scope_id, owner_tenant_id))',
            table_name
        );
    END LOOP;
END;
$rls$;

ALTER TABLE plugin_trust.view_revisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE plugin_trust.view_revisions FORCE ROW LEVEL SECURITY;
CREATE POLICY caller_isolation ON plugin_trust.view_revisions FOR ALL TO plugin_trust_admin
USING (
    plugin_trust.configured_setting('app.tenant_id') IS NOT NULL
    AND plugin_trust.configured_setting('app.caller_id') IS NOT NULL
    AND (
        owner_tenant_id = 'SYSTEM'
        OR owner_tenant_id = plugin_trust.configured_setting('app.tenant_id')
    )
)
WITH CHECK (
    owner_tenant_id = plugin_trust.configured_setting('app.tenant_id')
);
CREATE POLICY caller_read ON plugin_trust.view_revisions FOR SELECT TO plugin_trust_app
USING (
    plugin_trust.configured_setting('app.tenant_id') IS NOT NULL
    AND plugin_trust.configured_setting('app.caller_id') IS NOT NULL
    AND (
        owner_tenant_id = 'SYSTEM'
        OR owner_tenant_id = plugin_trust.configured_setting('app.tenant_id')
    )
);

ALTER TABLE plugin_trust.views ENABLE ROW LEVEL SECURITY;
ALTER TABLE plugin_trust.views FORCE ROW LEVEL SECURITY;
CREATE POLICY caller_isolation ON plugin_trust.views FOR ALL TO plugin_trust_admin
USING (plugin_trust.scope_visible(context_scope_type, context_scope_id, owner_tenant_id))
WITH CHECK (plugin_trust.scope_writable(context_scope_type, context_scope_id, owner_tenant_id));
CREATE POLICY caller_read ON plugin_trust.views FOR SELECT TO plugin_trust_app
USING (plugin_trust.scope_visible(context_scope_type, context_scope_id, owner_tenant_id));

ALTER TABLE plugin_trust.revocation_sets ENABLE ROW LEVEL SECURITY;
ALTER TABLE plugin_trust.revocation_sets FORCE ROW LEVEL SECURITY;
CREATE POLICY caller_isolation ON plugin_trust.revocation_sets FOR ALL TO plugin_trust_admin
USING (EXISTS (
    SELECT 1
    FROM plugin_trust.revocation_indexes index
    JOIN plugin_trust.views view ON view.revocation_index_digest = index.index_digest
    WHERE index.set_digest = revocation_sets.set_digest
      AND plugin_trust.scope_visible(
        view.context_scope_type, view.context_scope_id, view.owner_tenant_id
      )
))
WITH CHECK (
    plugin_trust.configured_setting('app.tenant_id') IS NOT NULL
    AND plugin_trust.configured_setting('app.caller_id') IS NOT NULL
);
CREATE POLICY caller_read ON plugin_trust.revocation_sets FOR SELECT TO plugin_trust_app
USING (EXISTS (
    SELECT 1
    FROM plugin_trust.revocation_indexes index
    JOIN plugin_trust.views view ON view.revocation_index_digest = index.index_digest
    WHERE index.set_digest = revocation_sets.set_digest
      AND plugin_trust.scope_visible(
        view.context_scope_type, view.context_scope_id, view.owner_tenant_id
      )
));

ALTER TABLE plugin_trust.revocation_set_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE plugin_trust.revocation_set_memberships FORCE ROW LEVEL SECURITY;
CREATE POLICY caller_isolation ON plugin_trust.revocation_set_memberships
FOR ALL TO plugin_trust_admin
USING (
    plugin_trust.configured_setting('app.tenant_id') IS NOT NULL
    AND plugin_trust.configured_setting('app.caller_id') IS NOT NULL
    AND owner_tenant_id = plugin_trust.configured_setting('app.tenant_id')
    AND EXISTS (
        SELECT 1
        FROM plugin_trust.revocation_indexes index
        JOIN plugin_trust.views view
          ON view.revocation_index_digest = index.index_digest
        WHERE index.set_digest = revocation_set_memberships.set_digest
          AND view.owner_tenant_id = revocation_set_memberships.owner_tenant_id
          AND plugin_trust.scope_visible(
            view.context_scope_type, view.context_scope_id, view.owner_tenant_id
          )
    )
)
WITH CHECK (
    plugin_trust.configured_setting('app.tenant_id') IS NOT NULL
    AND plugin_trust.configured_setting('app.caller_id') IS NOT NULL
    AND owner_tenant_id = plugin_trust.configured_setting('app.tenant_id')
);
CREATE POLICY caller_read ON plugin_trust.revocation_set_memberships
FOR SELECT TO plugin_trust_app
USING (
    plugin_trust.configured_setting('app.tenant_id') IS NOT NULL
    AND plugin_trust.configured_setting('app.caller_id') IS NOT NULL
    AND owner_tenant_id = plugin_trust.configured_setting('app.tenant_id')
    AND EXISTS (
        SELECT 1
        FROM plugin_trust.revocation_indexes index
        JOIN plugin_trust.views view
          ON view.revocation_index_digest = index.index_digest
        WHERE index.set_digest = revocation_set_memberships.set_digest
          AND view.owner_tenant_id = revocation_set_memberships.owner_tenant_id
          AND plugin_trust.scope_visible(
            view.context_scope_type, view.context_scope_id, view.owner_tenant_id
          )
    )
);

ALTER TABLE plugin_trust.revocation_indexes ENABLE ROW LEVEL SECURITY;
ALTER TABLE plugin_trust.revocation_indexes FORCE ROW LEVEL SECURITY;
CREATE POLICY caller_isolation ON plugin_trust.revocation_indexes FOR ALL TO plugin_trust_admin
USING (EXISTS (
    SELECT 1 FROM plugin_trust.views view
    WHERE view.revocation_index_digest = revocation_indexes.index_digest
      AND plugin_trust.scope_visible(
        view.context_scope_type, view.context_scope_id, view.owner_tenant_id
      )
))
WITH CHECK (
    plugin_trust.configured_setting('app.tenant_id') IS NOT NULL
    AND plugin_trust.configured_setting('app.caller_id') IS NOT NULL
);
CREATE POLICY caller_read ON plugin_trust.revocation_indexes FOR SELECT TO plugin_trust_app
USING (EXISTS (
    SELECT 1 FROM plugin_trust.views view
    WHERE view.revocation_index_digest = revocation_indexes.index_digest
      AND plugin_trust.scope_visible(
        view.context_scope_type, view.context_scope_id, view.owner_tenant_id
      )
));

ALTER TABLE plugin_trust.revocation_index_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE plugin_trust.revocation_index_entries FORCE ROW LEVEL SECURITY;
CREATE POLICY caller_isolation ON plugin_trust.revocation_index_entries FOR ALL TO plugin_trust_admin
USING (
    plugin_trust.scope_visible(scope_type, scope_id, fact_owner_tenant_id)
    AND (fact_owner_tenant_id = 'SYSTEM' OR owner_tenant_id = fact_owner_tenant_id)
    AND EXISTS (
        SELECT 1
        FROM plugin_trust.revocation_set_memberships membership
        JOIN plugin_trust.revocation_indexes index
          ON index.set_digest = membership.set_digest
        JOIN plugin_trust.views view
          ON view.revocation_index_digest = index.index_digest
        WHERE membership.owner_tenant_id = revocation_index_entries.owner_tenant_id
          AND membership.set_digest = revocation_index_entries.set_digest
          AND view.owner_tenant_id = revocation_index_entries.owner_tenant_id
          AND plugin_trust.scope_visible(
            view.context_scope_type, view.context_scope_id, view.owner_tenant_id
          )
    )
)
WITH CHECK (
    plugin_trust.configured_setting('app.tenant_id') IS NOT NULL
    AND plugin_trust.configured_setting('app.caller_id') IS NOT NULL
    AND owner_tenant_id = plugin_trust.configured_setting('app.tenant_id')
    AND (
        fact_owner_tenant_id = 'SYSTEM'
        OR fact_owner_tenant_id = plugin_trust.configured_setting('app.tenant_id')
    )
    AND plugin_trust.scope_visible(scope_type, scope_id, fact_owner_tenant_id)
);
CREATE POLICY caller_read ON plugin_trust.revocation_index_entries FOR SELECT TO plugin_trust_app
USING (
    plugin_trust.configured_setting('app.tenant_id') IS NOT NULL
    AND plugin_trust.configured_setting('app.caller_id') IS NOT NULL
    AND owner_tenant_id = plugin_trust.configured_setting('app.tenant_id')
    AND plugin_trust.scope_visible(scope_type, scope_id, fact_owner_tenant_id)
    AND (fact_owner_tenant_id = 'SYSTEM' OR owner_tenant_id = fact_owner_tenant_id)
    AND EXISTS (
        SELECT 1
        FROM plugin_trust.revocation_set_memberships membership
        JOIN plugin_trust.revocation_indexes index
          ON index.set_digest = membership.set_digest
        JOIN plugin_trust.views view
          ON view.revocation_index_digest = index.index_digest
        WHERE membership.owner_tenant_id = revocation_index_entries.owner_tenant_id
          AND membership.set_digest = revocation_index_entries.set_digest
          AND view.owner_tenant_id = revocation_index_entries.owner_tenant_id
          AND plugin_trust.scope_visible(
            view.context_scope_type, view.context_scope_id, view.owner_tenant_id
          )
    )
);

REVOKE ALL ON SCHEMA plugin_trust FROM PUBLIC;
GRANT USAGE ON SCHEMA plugin_trust TO plugin_trust_app, plugin_trust_admin;
GRANT SELECT ON plugin_trust.registry_heads TO plugin_trust_app;
GRANT SELECT ON ALL TABLES IN SCHEMA plugin_trust TO plugin_trust_app;
GRANT SELECT, INSERT ON plugin_trust.anchor_identities, plugin_trust.request_receipts TO plugin_trust_admin;
GRANT SELECT, INSERT ON plugin_trust.policies, plugin_trust.anchors, plugin_trust.revocations TO plugin_trust_admin;
GRANT SELECT, INSERT ON plugin_trust.events, plugin_trust.audit_records TO plugin_trust_admin;
GRANT SELECT, INSERT, UPDATE ON plugin_trust.outbox TO plugin_trust_admin;
GRANT SELECT, INSERT, UPDATE ON plugin_trust.views TO plugin_trust_admin;
GRANT SELECT, INSERT ON plugin_trust.view_revisions TO plugin_trust_admin;
GRANT SELECT, INSERT ON plugin_trust.revocation_sets, plugin_trust.revocation_indexes TO plugin_trust_admin;
GRANT SELECT, INSERT ON plugin_trust.revocation_set_memberships TO plugin_trust_admin;
GRANT SELECT, INSERT ON plugin_trust.revocation_index_entries TO plugin_trust_admin;
GRANT SELECT, INSERT, UPDATE ON plugin_trust.scope_heads, plugin_trust.consumer_cursors TO plugin_trust_admin;
GRANT SELECT, INSERT ON plugin_trust.consumer_inbox, plugin_trust.consumer_conflicts TO plugin_trust_admin;
GRANT SELECT, INSERT, DELETE ON plugin_trust.consumer_gaps TO plugin_trust_admin;
GRANT SELECT, UPDATE ON plugin_trust.registry_heads TO plugin_trust_admin;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA plugin_trust TO plugin_trust_admin;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA plugin_trust FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA plugin_trust TO plugin_trust_admin, plugin_trust_app;
