CREATE TABLE kernel_events.aggregate_heads (
    domain text COLLATE "C" NOT NULL,
    tenant_id text COLLATE "C" NOT NULL,
    caller_id text COLLATE "C" NOT NULL,
    aggregate_id text COLLATE "C" NOT NULL,
    last_event_seq bigint NOT NULL DEFAULT 0,
    business_state jsonb NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (domain, tenant_id, caller_id, aggregate_id),
    CONSTRAINT aggregate_identity_nonempty CHECK (
        tenant_id <> '' AND caller_id <> '' AND aggregate_id <> ''
    ),
    CONSTRAINT aggregate_scope_format CHECK (
        tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
        AND caller_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT aggregate_id_format CHECK (
        aggregate_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT aggregate_domain_valid CHECK (
        domain IN ('skill', 'mcp', 'knowledge', 'ontology', 'memory', 'model')
    ),
    CONSTRAINT aggregate_seq_nonnegative CHECK (last_event_seq >= 0),
    CONSTRAINT aggregate_state_object CHECK (jsonb_typeof(business_state) = 'object')
);

CREATE TABLE kernel_events.domain_events (
    domain text COLLATE "C" NOT NULL,
    tenant_id text COLLATE "C" NOT NULL,
    caller_id text COLLATE "C" NOT NULL,
    aggregate_id text COLLATE "C" NOT NULL,
    aggregate_seq bigint NOT NULL,
    event_id text COLLATE "C" NOT NULL,
    event_type text COLLATE "C" NOT NULL,
    occurred_at timestamptz NOT NULL,
    schema_version text COLLATE "C" NOT NULL,
    trace_id text COLLATE "C" NOT NULL,
    payload jsonb NOT NULL,
    payload_source text COLLATE "C" NOT NULL,
    payload_jcs bytea NOT NULL,
    payload_hash text COLLATE "C" NOT NULL,
    PRIMARY KEY (domain, tenant_id, caller_id, aggregate_id, aggregate_seq),
    CONSTRAINT domain_event_id_unique UNIQUE (tenant_id, caller_id, event_id),
    CONSTRAINT domain_event_identity_unique UNIQUE (
        domain, tenant_id, caller_id, aggregate_id, aggregate_seq, event_id
    ),
    CONSTRAINT event_identity_nonempty CHECK (
        tenant_id <> '' AND caller_id <> '' AND aggregate_id <> '' AND event_id <> ''
    ),
    CONSTRAINT event_scope_format CHECK (
        tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
        AND caller_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT event_aggregate_id_format CHECK (
        aggregate_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT event_id_format CHECK (
        event_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT event_domain_valid CHECK (
        domain IN ('skill', 'mcp', 'knowledge', 'ontology', 'memory', 'model')
    ),
    CONSTRAINT event_seq_positive CHECK (aggregate_seq >= 1),
    CONSTRAINT event_payload_object CHECK (jsonb_typeof(payload) = 'object'),
    CONSTRAINT event_payload_hash_valid CHECK (payload_hash ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT event_type_format CHECK (event_type ~ '^[a-z][a-z0-9_.-]{0,127}$'),
    CONSTRAINT event_schema_version_valid CHECK (
        schema_version ~ E'^[1-9][0-9]*\\.[0-9]+\\.[0-9]+$'
    ),
    CONSTRAINT event_trace_valid CHECK (
        trace_id ~ '^[0-9a-f]{32}$' AND trace_id <> repeat('0', 32)
    ),
    CONSTRAINT event_payload_jcs_size CHECK (
        octet_length(payload_jcs) BETWEEN 1 AND 1048576
    )
);

CREATE FUNCTION kernel_events.quote(value text)
RETURNS text LANGUAGE plpgsql IMMUTABLE SET search_path = '' AS $function$
DECLARE
    result text := value;
    codepoint integer;
    replacement text;
BEGIN
    IF value IS NULL THEN
        RETURN NULL;
    END IF;
    result := pg_catalog.replace(result, E'\\', E'\\\\');
    result := pg_catalog.replace(result, '"', E'\\"');
    FOR codepoint IN 1..31 LOOP
        replacement := CASE
            WHEN codepoint = 8 THEN E'\\b'
            WHEN codepoint = 9 THEN E'\\t'
            WHEN codepoint = 10 THEN E'\\n'
            WHEN codepoint = 12 THEN E'\\f'
            WHEN codepoint = 13 THEN E'\\r'
            ELSE E'\\u' || pg_catalog.lpad(
                pg_catalog.to_hex(codepoint), 4, '0'
            )
        END;
        result := pg_catalog.replace(result, pg_catalog.chr(codepoint), replacement);
    END LOOP;
    RETURN '"' || result || '"';
END
$function$;

CREATE FUNCTION kernel_events.utf16be(value text)
RETURNS bytea LANGUAGE sql IMMUTABLE SET search_path = '' AS $function$
    WITH chars AS (
        SELECT ordinality, pg_catalog.ascii(char_value) AS codepoint
        FROM pg_catalog.regexp_split_to_table(value, '') WITH ORDINALITY AS chars(char_value)
    ), encoded AS (
        SELECT ordinality,
            CASE
                WHEN codepoint <= 65535 THEN pg_catalog.lpad(
                    pg_catalog.to_hex(codepoint), 4, '0'
                )
                ELSE pg_catalog.lpad(
                    pg_catalog.to_hex(55296 + ((codepoint - 65536) >> 10)), 4, '0'
                ) || pg_catalog.lpad(
                    pg_catalog.to_hex(56320 + ((codepoint - 65536) & 1023)), 4, '0'
                )
            END AS hex
        FROM chars
    )
    SELECT CASE
        WHEN value IS NULL THEN NULL
        WHEN value = '' THEN ''::bytea
        ELSE (
            SELECT pg_catalog.decode(
                pg_catalog.string_agg(encoded.hex, '' ORDER BY encoded.ordinality), 'hex'
            )
            FROM encoded
        )
    END;
$function$;

CREATE FUNCTION kernel_events.format_digits(digits text, n integer, sign text = '')
RETURNS text LANGUAGE plpgsql IMMUTABLE SET search_path = '' AS $function$
DECLARE
    count integer;
    exponent integer;
BEGIN
    digits := pg_catalog.rtrim(digits, '0');
    count := pg_catalog.char_length(digits);
    IF count <= n AND n <= 21 THEN
        RETURN sign || digits || pg_catalog.repeat('0', n - count);
    ELSIF 0 < n AND n <= 21 THEN
        RETURN sign || pg_catalog.substr(digits, 1, n) || '.' || pg_catalog.substr(digits, n + 1);
    ELSIF -6 < n AND n <= 0 THEN
        RETURN sign || '0.' || pg_catalog.repeat('0', -n) || digits;
    END IF;
    exponent := n - 1;
    RETURN sign || pg_catalog.substr(digits, 1, 1)
        || CASE WHEN count > 1 THEN '.' || pg_catalog.substr(digits, 2) ELSE '' END
        || 'e' || CASE WHEN exponent >= 0 THEN '+' ELSE '' END || exponent;
END
$function$;


CREATE FUNCTION kernel_events.validate_integer(float_value float8, original_text text)
RETURNS void LANGUAGE plpgsql IMMUTABLE SET search_path = '' AS $function$
DECLARE
    raw bytea;
    exponent_bits integer;
    exponent integer;
    fraction bigint;
    mantissa numeric;
    divisor numeric;
    exact_value numeric;
BEGIN
    IF float_value = 0 THEN
        RETURN;
    END IF;
    raw := pg_catalog.float8send(pg_catalog.abs(float_value));
    exponent_bits := ((pg_catalog.get_byte(raw, 0) & 127) << 4)
        | (pg_catalog.get_byte(raw, 1) >> 4);
    fraction := (pg_catalog.get_byte(raw, 1) & 15)::bigint * 281474976710656
        + pg_catalog.get_byte(raw, 2)::bigint * 1099511627776
        + pg_catalog.get_byte(raw, 3)::bigint * 4294967296
        + pg_catalog.get_byte(raw, 4)::bigint * 16777216
        + pg_catalog.get_byte(raw, 5)::bigint * 65536
        + pg_catalog.get_byte(raw, 6)::bigint * 256
        + pg_catalog.get_byte(raw, 7)::bigint;
    IF exponent_bits = 0 THEN
        mantissa := fraction;
        exponent := -1074;
    ELSE
        mantissa := fraction + 4503599627370496;
        exponent := exponent_bits - 1023 - 52;
    END IF;
    IF exponent >= 0 THEN
        exact_value := mantissa * pg_catalog.power(2::numeric, exponent);
    ELSE
        divisor := pg_catalog.power(2::numeric, -exponent);
        IF mantissa % divisor <> 0 THEN
            RAISE EXCEPTION 'integer is not exactly representable in IEEE 754 binary64'
                USING ERRCODE = '22023';
        END IF;
        exact_value := mantissa / divisor;
    END IF;
    IF exact_value = pg_catalog.abs(original_text::numeric) THEN
        RETURN;
    END IF;
    IF pg_catalog.abs(kernel_events.number_from_float(float_value)::numeric)
        <> pg_catalog.abs(original_text::numeric) THEN
        RAISE EXCEPTION 'integer is not exactly representable in IEEE 754 binary64'
            USING ERRCODE = '22023';
    END IF;
END
$function$;


CREATE FUNCTION kernel_events.number_from_float(value float8)
RETURNS text LANGUAGE plpgsql IMMUTABLE SET search_path = '' SET extra_float_digits = 1 AS $function$
DECLARE
    sign text := '';
    source_text text;
    coefficient text;
    exponent_marker text;
    exponent_text text;
    exponent integer;
    integer_part text;
    fraction text;
    combined text;
    digits text;
    n integer;
    k integer;
    prefix bigint;
    candidates bigint[];
    s bigint;
    candidate_text text;
    candidate_float float8;
    candidate_decimal numeric;
    actual numeric;
    distance numeric;
    best_distance numeric;
    best_s bigint;
    best_n integer;
BEGIN
    IF value::text IN ('NaN', 'Infinity', '-Infinity') THEN
        RAISE EXCEPTION 'non-finite numbers are not valid JSON numbers' USING ERRCODE = '22023';
    END IF;
    IF value = 0 THEN
        RETURN '0';
    END IF;
    IF value < 0 THEN
        sign := '-';
    END IF;
    source_text := pg_catalog.abs(value)::text;
    actual := source_text::numeric;
    coefficient := pg_catalog.split_part(source_text, 'e', 1);
    exponent_marker := pg_catalog.split_part(source_text, 'e', 2);
    exponent := CASE WHEN exponent_marker = '' THEN 0 ELSE exponent_marker::integer END;
    integer_part := pg_catalog.split_part(coefficient, '.', 1);
    fraction := pg_catalog.split_part(coefficient, '.', 2);
    combined := integer_part || fraction;
    digits := pg_catalog.ltrim(combined, '0');
    n := pg_catalog.char_length(integer_part) + exponent
        - (pg_catalog.char_length(combined) - pg_catalog.char_length(digits));
    FOR k IN 1..17 LOOP
        IF pg_catalog.char_length(digits) < k THEN
            CONTINUE;
        END IF;
        prefix := pg_catalog.substr(digits, 1, k)::bigint;
        candidates := ARRAY[prefix - 1, prefix, prefix + 1];
        best_s := NULL;
        best_distance := NULL;
        FOREACH s IN ARRAY candidates LOOP
            IF s <= 0 THEN
                CONTINUE;
            END IF;
            BEGIN
                candidate_text := s::text || 'e' || (n - k)::text;
                candidate_float := candidate_text::float8;
            EXCEPTION WHEN numeric_value_out_of_range THEN
                CONTINUE;
            END;
            IF candidate_float <> pg_catalog.abs(value) THEN
                CONTINUE;
            END IF;
            candidate_decimal := s::numeric * pg_catalog.power(10::numeric, n - k);
            distance := pg_catalog.abs(candidate_decimal - actual);
            IF best_s IS NULL OR distance < best_distance
                OR (distance = best_distance AND (
                    (s % 2 = 0 AND best_s % 2 = 1)
                    OR (s % 2 = best_s % 2 AND s < best_s)
                )) THEN
                best_s := s;
                best_distance := distance;
                best_n := n - k + pg_catalog.char_length(s::text);
            END IF;
        END LOOP;
        IF best_s IS NOT NULL THEN
            RETURN kernel_events.format_digits(best_s::text, best_n, sign);
        END IF;
    END LOOP;
    RAISE EXCEPTION 'unable to derive ECMAScript shortest number' USING ERRCODE = '22023';
END
$function$;


CREATE FUNCTION kernel_events.number(value jsonb)
RETURNS text LANGUAGE plpgsql IMMUTABLE SET search_path = '' AS $function$
DECLARE
    source_text text := value #>> '{}';
    float_value float8;
BEGIN
    BEGIN
        float_value := source_text::float8;
    EXCEPTION WHEN numeric_value_out_of_range THEN
        RAISE EXCEPTION 'number is outside the IEEE 754 binary64 domain' USING ERRCODE = '22023';
    END;
    RETURN kernel_events.number_from_float(float_value);
END
$function$;


CREATE FUNCTION kernel_events.validate_integer_tokens(source text)
RETURNS void LANGUAGE plpgsql IMMUTABLE SET search_path = '' AS $function$
DECLARE
    without_strings text;
    v_token text;
    v_matches text[];
BEGIN
    without_strings := pg_catalog.regexp_replace(
        source, E'"(\\\\.|[^"\\\\])*"', '""', 'g'
    );
    FOR v_matches IN
        SELECT pg_catalog.regexp_matches(
            without_strings, E'(-?[0-9]+(\\.[0-9]+)?([eE][+-]?[0-9]+)?)', 'g'
        )
    LOOP
        v_token := v_matches[1];
        IF pg_catalog.strpos(v_token, '.') = 0
            AND pg_catalog.strpos(v_token, 'e') = 0
            AND pg_catalog.strpos(v_token, 'E') = 0 THEN
            BEGIN
                PERFORM kernel_events.validate_integer(v_token::float8, v_token);
            EXCEPTION WHEN numeric_value_out_of_range THEN
                RAISE EXCEPTION 'integer is outside the IEEE 754 binary64 domain'
                    USING ERRCODE = '22023';
            END;
        END IF;
    END LOOP;
END
$function$;


CREATE FUNCTION kernel_events.canonical(value jsonb, depth integer = 0)
RETURNS text LANGUAGE plpgsql IMMUTABLE SET search_path = '' AS $function$
DECLARE
    kind text := pg_catalog.jsonb_typeof(value);
    key text;
    member jsonb;
    parts text[] := ARRAY[]::text[];
    result text;
BEGIN
    IF depth > 64 THEN
        RAISE EXCEPTION 'JCS nesting depth exceeds 64' USING ERRCODE = '54000';
    END IF;
    IF pg_catalog.pg_column_size(value) > 1048576 THEN
        RAISE EXCEPTION 'JSONB input exceeds the bounded JCS input size' USING ERRCODE = '54000';
    END IF;
    IF kind = 'string' THEN
        result := kernel_events.quote(value #>> '{}');
    ELSIF kind = 'number' THEN
        result := kernel_events.number(value);
    ELSIF kind = 'boolean' THEN
        result := CASE WHEN value::boolean THEN 'true' ELSE 'false' END;
    ELSIF kind = 'null' THEN
        result := 'null';
    ELSIF kind = 'array' THEN
        FOR member IN SELECT * FROM pg_catalog.jsonb_array_elements(value) LOOP
            parts := parts || kernel_events.canonical(member, depth + 1);
        END LOOP;
        result := '[' || pg_catalog.array_to_string(parts, ',') || ']';
    ELSIF kind = 'object' THEN
        FOR key, member IN
            SELECT e.key, e.value FROM pg_catalog.jsonb_each(value) AS e
            ORDER BY kernel_events.utf16be(e.key)
        LOOP
            parts := parts || (
                kernel_events.quote(key) || ':' || kernel_events.canonical(member, depth + 1)
            );
        END LOOP;
        result := '{' || pg_catalog.array_to_string(parts, ',') || '}';
    ELSE
        RAISE EXCEPTION 'unsupported JSON value' USING ERRCODE = '22023';
    END IF;
    IF pg_catalog.octet_length(result) > 1048576 THEN
        RAISE EXCEPTION 'canonical payload exceeds 1 MiB' USING ERRCODE = '54000';
    END IF;
    RETURN result;
END
$function$;


CREATE FUNCTION kernel_events.verify_domain_event()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $function$
DECLARE
    v_canonical text;
    v_bytes bytea;
    v_head_seq bigint;
    v_previous_seq bigint;
BEGIN
    IF pg_catalog.octet_length(NEW.payload_source) > 1048576 THEN
        RAISE EXCEPTION 'JSON source exceeds 1 MiB' USING ERRCODE = '54000';
    END IF;
    IF NOT (NEW.payload_source IS JSON WITH UNIQUE KEYS) THEN
        RAISE EXCEPTION 'JSON source must be valid and contain unique object keys'
            USING ERRCODE = '22023';
    END IF;
    PERFORM kernel_events.validate_integer_tokens(NEW.payload_source);
    IF NEW.payload_source::jsonb <> NEW.payload THEN
        RAISE EXCEPTION 'JSON source does not match JSONB payload' USING ERRCODE = '22023';
    END IF;
    v_canonical := kernel_events.canonical(NEW.payload, 0);
    v_bytes := pg_catalog.convert_to(v_canonical, 'UTF8');
    IF v_bytes <> NEW.payload_jcs THEN
        RAISE EXCEPTION 'payload_jcs is not the database-computed canonical payload'
            USING ERRCODE = '22023';
    END IF;
    IF NEW.payload_hash <> 'sha256:' || pg_catalog.lower(
        pg_catalog.encode(pg_catalog.sha256(v_bytes), 'hex')
    ) THEN
        RAISE EXCEPTION 'payload_hash does not match the canonical payload'
            USING ERRCODE = '22023';
    END IF;
    SELECT h.last_event_seq INTO v_head_seq
        FROM kernel_events.aggregate_heads AS h
        WHERE h.domain = NEW.domain AND h.tenant_id = NEW.tenant_id
        AND h.caller_id = NEW.caller_id AND h.aggregate_id = NEW.aggregate_id
        FOR UPDATE;
    IF NOT FOUND OR v_head_seq IS DISTINCT FROM NEW.aggregate_seq THEN
        RAISE EXCEPTION 'aggregate head does not match the event sequence'
            USING ERRCODE = '22023';
    END IF;
    IF TG_OP = 'INSERT' THEN
        SELECT pg_catalog.max(e.aggregate_seq) INTO v_previous_seq
            FROM kernel_events.domain_events AS e
            WHERE e.domain = NEW.domain AND e.tenant_id = NEW.tenant_id
            AND e.caller_id = NEW.caller_id AND e.aggregate_id = NEW.aggregate_id;
        IF NEW.aggregate_seq IS DISTINCT FROM COALESCE(v_previous_seq, 0::bigint) + 1 THEN
            RAISE EXCEPTION 'event sequence does not immediately follow retained history'
                USING ERRCODE = '22023';
        END IF;
    END IF;
    RETURN NEW;
END
$function$;

CREATE TRIGGER domain_event_jcs_verified
    BEFORE INSERT OR UPDATE ON kernel_events.domain_events
    FOR EACH ROW EXECUTE FUNCTION kernel_events.verify_domain_event();

CREATE TABLE kernel_events.outbox_publications (
    domain text COLLATE "C" NOT NULL,
    tenant_id text COLLATE "C" NOT NULL,
    caller_id text COLLATE "C" NOT NULL,
    aggregate_id text COLLATE "C" NOT NULL,
    aggregate_seq bigint NOT NULL,
    event_id text COLLATE "C" NOT NULL,
    published_at timestamptz,
    lease_owner text COLLATE "C",
    lease_epoch bigint NOT NULL DEFAULT 0,
    lease_expires_at timestamptz,
    PRIMARY KEY (domain, tenant_id, caller_id, aggregate_id, aggregate_seq),
    CONSTRAINT outbox_event_id_unique UNIQUE (tenant_id, caller_id, event_id),
    CONSTRAINT outbox_event_fk FOREIGN KEY (
        domain, tenant_id, caller_id, aggregate_id, aggregate_seq, event_id
    ) REFERENCES kernel_events.domain_events (
        domain, tenant_id, caller_id, aggregate_id, aggregate_seq, event_id
    ),
    CONSTRAINT outbox_identity_nonempty CHECK (tenant_id <> '' AND caller_id <> ''),
    CONSTRAINT outbox_scope_format CHECK (
        tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
        AND caller_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT outbox_aggregate_id_format CHECK (
        aggregate_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT outbox_event_id_format CHECK (
        event_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT outbox_epoch_nonnegative CHECK (lease_epoch >= 0)
);

CREATE INDEX outbox_unpublished_order ON kernel_events.outbox_publications (
    domain, tenant_id, caller_id, aggregate_id, aggregate_seq
) WHERE published_at IS NULL;

CREATE TABLE kernel_events.consumer_cursors (
    consumer_name text COLLATE "C" NOT NULL,
    domain text COLLATE "C" NOT NULL,
    tenant_id text COLLATE "C" NOT NULL,
    caller_id text COLLATE "C" NOT NULL,
    aggregate_id text COLLATE "C" NOT NULL,
    last_applied_seq bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (consumer_name, domain, tenant_id, caller_id, aggregate_id),
    CONSTRAINT cursor_identity_nonempty CHECK (
        consumer_name <> '' AND tenant_id <> '' AND caller_id <> '' AND aggregate_id <> ''
    ),
    CONSTRAINT cursor_scope_format CHECK (
        tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
        AND caller_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT cursor_aggregate_id_format CHECK (
        aggregate_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT cursor_seq_nonnegative CHECK (last_applied_seq >= 0),
    CONSTRAINT cursor_domain_valid CHECK (
        domain IN ('skill', 'mcp', 'knowledge', 'ontology', 'memory', 'model')
    )
);

CREATE TABLE kernel_events.consumer_inbox (
    consumer_name text COLLATE "C" NOT NULL,
    domain text COLLATE "C" NOT NULL,
    tenant_id text COLLATE "C" NOT NULL,
    caller_id text COLLATE "C" NOT NULL,
    aggregate_id text COLLATE "C" NOT NULL,
    aggregate_seq bigint NOT NULL,
    event_id text COLLATE "C" NOT NULL,
    event_type text COLLATE "C" NOT NULL,
    occurred_at timestamptz NOT NULL,
    schema_version text COLLATE "C" NOT NULL,
    trace_id text COLLATE "C" NOT NULL,
    payload_hash text COLLATE "C" NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (consumer_name, tenant_id, caller_id, event_id),
    CONSTRAINT inbox_stream_seq_unique UNIQUE (
        consumer_name, domain, tenant_id, caller_id, aggregate_id, aggregate_seq
    ),
    CONSTRAINT inbox_identity_nonempty CHECK (
        consumer_name <> '' AND tenant_id <> '' AND caller_id <> ''
        AND aggregate_id <> '' AND event_id <> ''
    ),
    CONSTRAINT inbox_scope_format CHECK (
        tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
        AND caller_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT inbox_aggregate_id_format CHECK (
        aggregate_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT inbox_event_id_format CHECK (
        event_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT inbox_seq_positive CHECK (aggregate_seq >= 1),
    CONSTRAINT inbox_payload_hash_valid CHECK (payload_hash ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT inbox_domain_valid CHECK (
        domain IN ('skill', 'mcp', 'knowledge', 'ontology', 'memory', 'model')
    )
);

CREATE FUNCTION kernel_events.verify_consumer_inbox()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $function$
DECLARE
    v_event kernel_events.domain_events%ROWTYPE;
BEGIN
    SELECT * INTO v_event
        FROM kernel_events.domain_events AS e
        WHERE e.tenant_id = NEW.tenant_id AND e.caller_id = NEW.caller_id
        AND e.event_id = NEW.event_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'inbox event does not exist in the caller scope'
            USING ERRCODE = 'A0005';
    END IF;
    IF NEW.domain IS DISTINCT FROM v_event.domain
        OR NEW.aggregate_id IS DISTINCT FROM v_event.aggregate_id
        OR NEW.aggregate_seq IS DISTINCT FROM v_event.aggregate_seq
        OR NEW.event_type IS DISTINCT FROM v_event.event_type
        OR NEW.occurred_at IS DISTINCT FROM v_event.occurred_at
        OR NEW.schema_version IS DISTINCT FROM v_event.schema_version
        OR NEW.trace_id IS DISTINCT FROM v_event.trace_id
        OR NEW.payload_hash IS DISTINCT FROM v_event.payload_hash THEN
        RAISE EXCEPTION 'inbox evidence does not match the stored event'
            USING ERRCODE = 'A0005';
    END IF;
    RETURN NEW;
END
$function$;

CREATE TRIGGER consumer_inbox_source_verified
    BEFORE INSERT ON kernel_events.consumer_inbox
    FOR EACH ROW EXECUTE FUNCTION kernel_events.verify_consumer_inbox();

CREATE TABLE kernel_events.consumer_gaps (
    consumer_name text COLLATE "C" NOT NULL,
    domain text COLLATE "C" NOT NULL,
    tenant_id text COLLATE "C" NOT NULL,
    caller_id text COLLATE "C" NOT NULL,
    aggregate_id text COLLATE "C" NOT NULL,
    expected_seq bigint NOT NULL,
    observed_seq bigint NOT NULL,
    event_id text COLLATE "C" NOT NULL,
    payload_hash text COLLATE "C" NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (
        consumer_name, domain, tenant_id, caller_id, aggregate_id, observed_seq
    ),
    CONSTRAINT gap_identity_nonempty CHECK (
        consumer_name <> '' AND tenant_id <> '' AND caller_id <> '' AND aggregate_id <> ''
    ),
    CONSTRAINT gap_scope_format CHECK (
        tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
        AND caller_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT gap_aggregate_id_format CHECK (
        aggregate_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT gap_event_id_format CHECK (
        event_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT gap_is_future CHECK (observed_seq > expected_seq AND expected_seq >= 1),
    CONSTRAINT gap_domain_valid CHECK (
        domain IN ('skill', 'mcp', 'knowledge', 'ontology', 'memory', 'model')
    )
);

CREATE TABLE kernel_events.consumer_conflicts (
    consumer_name text COLLATE "C" NOT NULL,
    domain text COLLATE "C" NOT NULL,
    tenant_id text COLLATE "C" NOT NULL,
    caller_id text COLLATE "C" NOT NULL,
    aggregate_id text COLLATE "C" NOT NULL,
    expected_seq bigint NOT NULL,
    observed_seq bigint NOT NULL,
    event_id text COLLATE "C" NOT NULL,
    payload_hash text COLLATE "C" NOT NULL,
    reason_code text COLLATE "C" NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (consumer_name, domain, tenant_id, caller_id, aggregate_id),
    CONSTRAINT conflict_identity_nonempty CHECK (
        consumer_name <> '' AND tenant_id <> '' AND caller_id <> '' AND aggregate_id <> ''
    ),
    CONSTRAINT conflict_scope_format CHECK (
        tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
        AND caller_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT conflict_aggregate_id_format CHECK (
        aggregate_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT conflict_event_id_format CHECK (
        event_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,255}$'
    ),
    CONSTRAINT conflict_seq_positive CHECK (expected_seq >= 1 AND observed_seq >= 1),
    CONSTRAINT conflict_domain_valid CHECK (
        domain IN ('skill', 'mcp', 'knowledge', 'ontology', 'memory', 'model')
    )
);

ALTER TABLE kernel_events.aggregate_heads ENABLE ROW LEVEL SECURITY;
ALTER TABLE kernel_events.aggregate_heads FORCE ROW LEVEL SECURITY;
ALTER TABLE kernel_events.domain_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE kernel_events.domain_events FORCE ROW LEVEL SECURITY;
ALTER TABLE kernel_events.outbox_publications ENABLE ROW LEVEL SECURITY;
ALTER TABLE kernel_events.outbox_publications FORCE ROW LEVEL SECURITY;
ALTER TABLE kernel_events.consumer_cursors ENABLE ROW LEVEL SECURITY;
ALTER TABLE kernel_events.consumer_cursors FORCE ROW LEVEL SECURITY;
ALTER TABLE kernel_events.consumer_inbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE kernel_events.consumer_inbox FORCE ROW LEVEL SECURITY;
ALTER TABLE kernel_events.consumer_gaps ENABLE ROW LEVEL SECURITY;
ALTER TABLE kernel_events.consumer_gaps FORCE ROW LEVEL SECURITY;
ALTER TABLE kernel_events.consumer_conflicts ENABLE ROW LEVEL SECURITY;
ALTER TABLE kernel_events.consumer_conflicts FORCE ROW LEVEL SECURITY;

CREATE POLICY caller_isolation ON kernel_events.aggregate_heads USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
);
CREATE POLICY caller_isolation ON kernel_events.domain_events USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
);
CREATE POLICY caller_isolation ON kernel_events.outbox_publications USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
);
CREATE POLICY caller_isolation ON kernel_events.consumer_cursors USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
);
CREATE POLICY caller_isolation ON kernel_events.consumer_inbox USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
);
CREATE POLICY caller_isolation ON kernel_events.consumer_gaps USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
);
CREATE POLICY caller_isolation ON kernel_events.consumer_conflicts USING (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
) WITH CHECK (
    tenant_id = NULLIF(current_setting('app.tenant_id', true), '')
    AND caller_id = NULLIF(current_setting('app.caller_id', true), '')
);

ALTER TABLE kernel_events._ars_migration_history
    ALTER COLUMN phase TYPE text COLLATE "C",
    ALTER COLUMN revision TYPE text COLLATE "C",
    ALTER COLUMN checksum TYPE text COLLATE "C",
    ALTER COLUMN file_name TYPE text COLLATE "C";

GRANT USAGE ON SCHEMA kernel_events TO kernel_app;
GRANT SELECT, INSERT ON kernel_events.domain_events TO kernel_app;
GRANT SELECT, INSERT ON kernel_events.aggregate_heads TO kernel_app;
GRANT UPDATE (last_event_seq, business_state) ON kernel_events.aggregate_heads TO kernel_app;
GRANT SELECT, INSERT ON kernel_events.outbox_publications TO kernel_app;
GRANT UPDATE (
    published_at, lease_owner, lease_epoch, lease_expires_at
) ON kernel_events.outbox_publications TO kernel_app;
GRANT SELECT, INSERT ON kernel_events.consumer_cursors TO kernel_app;
GRANT UPDATE (last_applied_seq) ON kernel_events.consumer_cursors TO kernel_app;
GRANT SELECT, INSERT ON kernel_events.consumer_inbox TO kernel_app;
GRANT SELECT, INSERT, DELETE ON kernel_events.consumer_gaps TO kernel_app;
GRANT UPDATE (
    expected_seq, observed_seq, event_id, payload_hash, updated_at
) ON kernel_events.consumer_gaps TO kernel_app;
GRANT SELECT, INSERT ON kernel_events.consumer_conflicts TO kernel_app;


REVOKE ALL ON ALL FUNCTIONS IN SCHEMA kernel_events FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA kernel_events TO kernel_app;
