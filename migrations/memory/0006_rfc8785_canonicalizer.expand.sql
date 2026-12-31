-- S06: domain-local bounded RFC 8785 (JCS) parser/canonicalizer in memory schema; IMMUTABLE SECURITY INVOKER, pinned search_path, revoked from PUBLIC/memory_app; S07 definer trigger calls it.
CREATE TYPE memory.jcs_string_result AS (decoded bytea, sort_key bytea, canonical text, next_position integer);
CREATE TYPE memory.jcs_value_result AS (kind text, canonical text, next_position integer);
REVOKE ALL ON TYPE memory.jcs_string_result, memory.jcs_value_result FROM PUBLIC, memory_app;
CREATE FUNCTION memory.jcs_utf16be(value text) RETURNS bytea LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path = '' AS $function$
DECLARE src bytea; total integer; pos integer := 0; b1 integer; b2 integer; b3 integer; codepoint integer;
    parts text[] := ARRAY[]::text[]; part_count integer := 0; part_capacity integer := 0;
BEGIN
    IF value IS NULL THEN RETURN NULL; END IF; IF value = '' THEN RETURN ''::bytea; END IF;
    src := pg_catalog.convert_to(value, 'UTF8'); total := pg_catalog.octet_length(src);
    IF total = pg_catalog.char_length(value) THEN RETURN pg_catalog.decode(pg_catalog.regexp_replace(
        pg_catalog.encode(src, 'hex'), '(..)', E'00\\1', 'g'), 'hex'); END IF;
    WHILE pos < total LOOP
        b1 := pg_catalog.get_byte(src, pos);
        IF b1 < 128 THEN codepoint := b1; pos := pos + 1;
        ELSIF b1 < 224 THEN codepoint := ((b1 & 31) << 6) | (pg_catalog.get_byte(src, pos + 1) & 63); pos := pos + 2;
        ELSIF b1 < 240 THEN b2 := pg_catalog.get_byte(src, pos + 1); b3 := pg_catalog.get_byte(src, pos + 2);
            codepoint := ((b1 & 15) << 12) | ((b2 & 63) << 6) | (b3 & 63); pos := pos + 3;
        ELSE codepoint := ((b1 & 7) << 18) | ((pg_catalog.get_byte(src, pos + 1) & 63) << 12)
                | ((pg_catalog.get_byte(src, pos + 2) & 63) << 6) | (pg_catalog.get_byte(src, pos + 3) & 63);
            pos := pos + 4; END IF;
        IF part_count >= part_capacity THEN
            part_capacity := GREATEST(16, part_capacity * 2); parts := parts || pg_catalog.array_fill(''::text, ARRAY[part_capacity - part_count]);
        END IF; part_count := part_count + 1;
        IF codepoint <= 65535 THEN parts[part_count] := pg_catalog.lpad(pg_catalog.to_hex(codepoint), 4, '0');
        ELSE parts[part_count] := pg_catalog.lpad(pg_catalog.to_hex(55296 + ((codepoint - 65536) >> 10)), 4, '0') || pg_catalog.lpad(pg_catalog.to_hex(56320 + ((codepoint - 65536) & 1023)), 4, '0'); END IF;
    END LOOP;
    RETURN pg_catalog.decode(pg_catalog.array_to_string(parts[1:part_count], ''), 'hex');
END $function$;
CREATE FUNCTION memory.jcs_format_digits(digits text, n integer, sign text = '') RETURNS text LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path = '' AS $function$
DECLARE count integer; exponent integer;
BEGIN
    digits := pg_catalog.rtrim(digits, '0'); count := pg_catalog.char_length(digits);
    IF count <= n AND n <= 21 THEN RETURN sign || digits || pg_catalog.repeat('0', n - count);
    ELSIF 0 < n AND n <= 21 THEN RETURN sign || pg_catalog.substr(digits, 1, n) || '.' || pg_catalog.substr(digits, n + 1);
    ELSIF -6 < n AND n <= 0 THEN RETURN sign || '0.' || pg_catalog.repeat('0', -n) || digits; END IF;
    exponent := n - 1;
    RETURN sign || pg_catalog.substr(digits, 1, 1)
        || CASE WHEN count > 1 THEN '.' || pg_catalog.substr(digits, 2) ELSE '' END
        || 'e' || CASE WHEN exponent >= 0 THEN '+' ELSE '' END || exponent;
END $function$;
CREATE FUNCTION memory.jcs_validate_integer(float_value float8, original_text text) RETURNS void LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path = '' AS $function$
DECLARE raw bytea; exponent_bits integer; exponent integer; fraction bigint; mantissa numeric;
    divisor numeric; exact_value numeric;
BEGIN
    IF float_value = 0 THEN RETURN; END IF;
    raw := pg_catalog.float8send(pg_catalog.abs(float_value));
    exponent_bits := ((pg_catalog.get_byte(raw, 0) & 127) << 4) | (pg_catalog.get_byte(raw, 1) >> 4);
    fraction := (pg_catalog.get_byte(raw, 1) & 15)::bigint * 281474976710656
        + pg_catalog.get_byte(raw, 2)::bigint * 1099511627776
        + pg_catalog.get_byte(raw, 3)::bigint * 4294967296
        + pg_catalog.get_byte(raw, 4)::bigint * 16777216
        + pg_catalog.get_byte(raw, 5)::bigint * 65536
        + pg_catalog.get_byte(raw, 6)::bigint * 256 + pg_catalog.get_byte(raw, 7)::bigint;
    IF exponent_bits = 0 THEN mantissa := fraction; exponent := -1074;
    ELSE mantissa := fraction + 4503599627370496; exponent := exponent_bits - 1023 - 52; END IF;
    IF exponent >= 0 THEN exact_value := mantissa * pg_catalog.power(2::numeric, exponent);
    ELSE
        divisor := pg_catalog.power(2::numeric, -exponent);
        IF mantissa % divisor <> 0 THEN
            RAISE EXCEPTION 'integer is not exactly representable in IEEE 754 binary64' USING ERRCODE = '22023';
        END IF;
        exact_value := mantissa / divisor;
    END IF;
    IF exact_value = pg_catalog.abs(original_text::numeric) THEN RETURN; END IF;
    IF pg_catalog.abs(memory.jcs_number_from_float(float_value)::numeric)
        <> pg_catalog.abs(original_text::numeric) THEN
        RAISE EXCEPTION 'integer is not exactly representable in IEEE 754 binary64' USING ERRCODE = '22023';
    END IF;
END $function$;
CREATE FUNCTION memory.jcs_number_from_float(value float8) RETURNS text LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path = '' SET extra_float_digits = 1 AS $function$
DECLARE sign text := ''; source_text text; coefficient text; exponent_marker text; exponent integer;
    integer_part text; fraction text; combined text; digits text; n integer; k integer; max_digits integer; prefix bigint;
    candidates bigint[]; s bigint; candidate_text text; candidate_float float8; candidate_decimal numeric;
    actual numeric; distance numeric; best_distance numeric; best_s bigint; best_n integer;
BEGIN
    IF value::text IN ('NaN', 'Infinity', '-Infinity') THEN
        RAISE EXCEPTION 'non-finite numbers are not valid JSON numbers' USING ERRCODE = '22023';
    END IF;
    IF value = 0 THEN RETURN '0'; END IF;
    IF value < 0 THEN sign := '-'; END IF;
    source_text := pg_catalog.abs(value)::text; actual := source_text::numeric;
    coefficient := pg_catalog.split_part(source_text, 'e', 1);
    exponent_marker := pg_catalog.split_part(source_text, 'e', 2);
    exponent := CASE WHEN exponent_marker = '' THEN 0 ELSE exponent_marker::integer END;
    integer_part := pg_catalog.split_part(coefficient, '.', 1);
    fraction := pg_catalog.split_part(coefficient, '.', 2);
    combined := integer_part || fraction; digits := pg_catalog.ltrim(combined, '0');
    n := pg_catalog.char_length(integer_part) + exponent
        - (pg_catalog.char_length(combined) - pg_catalog.char_length(digits));
    max_digits := LEAST(17, pg_catalog.char_length(digits));
    -- PG 16.15 float8::text is not ECMA-262 shortest (1e23 -> 9.999999999999999e+22;
    -- 0.12345678901234567 -> 0.12345678901234566), so the search starts at k=1 and
    -- returns the first round-trip; there are no BEGIN/EXCEPTION subtransactions here.
    FOR k IN 1..max_digits LOOP
        prefix := pg_catalog.substr(digits, 1, k)::bigint;
        candidates := ARRAY[prefix - 1, prefix, prefix + 1];
        best_s := NULL; best_distance := NULL;
        FOREACH s IN ARRAY candidates LOOP
            IF s <= 0 THEN CONTINUE; END IF;
            candidate_text := s::text || 'e' || (n - k)::text;
            IF (n - k < -290 OR n - k > 290)
                AND NOT pg_catalog.pg_input_is_valid(candidate_text, 'float8') THEN CONTINUE; END IF;
            candidate_float := candidate_text::float8;
            IF candidate_float <> pg_catalog.abs(value) THEN CONTINUE; END IF;
            candidate_decimal := s::numeric * pg_catalog.power(10::numeric, n - k);
            distance := pg_catalog.abs(candidate_decimal - actual);
            IF best_s IS NULL OR distance < best_distance OR (distance = best_distance AND (
                (s % 2 = 0 AND best_s % 2 = 1) OR (s % 2 = best_s % 2 AND s < best_s))) THEN
                best_s := s; best_distance := distance; best_n := n - k + pg_catalog.char_length(s::text);
            END IF;
        END LOOP;
        IF best_s IS NOT NULL THEN RETURN memory.jcs_format_digits(best_s::text, best_n, sign); END IF;
    END LOOP;
    RAISE EXCEPTION 'unable to derive ECMAScript shortest number' USING ERRCODE = '22023';
END $function$;
CREATE FUNCTION memory.jcs_utf8_codepoint(codepoint integer) RETURNS bytea LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path = '' AS $function$
DECLARE encoded text;
BEGIN
    IF codepoint < 0 OR codepoint > 1114111 OR codepoint BETWEEN 55296 AND 57343 THEN
        RAISE EXCEPTION 'invalid Unicode codepoint' USING ERRCODE = '22023';
    END IF;
    IF codepoint <= 127 THEN encoded := pg_catalog.lpad(pg_catalog.to_hex(codepoint), 2, '0');
    ELSIF codepoint <= 2047 THEN encoded := pg_catalog.lpad(pg_catalog.to_hex(192 + (codepoint >> 6)), 2, '0')
        || pg_catalog.lpad(pg_catalog.to_hex(128 + (codepoint & 63)), 2, '0');
    ELSIF codepoint <= 65535 THEN encoded := pg_catalog.lpad(pg_catalog.to_hex(224 + (codepoint >> 12)), 2, '0')
        || pg_catalog.lpad(pg_catalog.to_hex(128 + ((codepoint >> 6) & 63)), 2, '0')
        || pg_catalog.lpad(pg_catalog.to_hex(128 + (codepoint & 63)), 2, '0');
    ELSE encoded := pg_catalog.lpad(pg_catalog.to_hex(240 + (codepoint >> 18)), 2, '0')
        || pg_catalog.lpad(pg_catalog.to_hex(128 + ((codepoint >> 12) & 63)), 2, '0')
        || pg_catalog.lpad(pg_catalog.to_hex(128 + ((codepoint >> 6) & 63)), 2, '0')
        || pg_catalog.lpad(pg_catalog.to_hex(128 + (codepoint & 63)), 2, '0'); END IF;
    RETURN pg_catalog.decode(encoded, 'hex');
END $function$;
CREATE FUNCTION memory.jcs_canonical_codepoint(codepoint integer) RETURNS text LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path = '' AS $function$
BEGIN
    IF codepoint <= 31 THEN RETURN CASE codepoint
        WHEN 8 THEN pg_catalog.chr(92) || 'b' WHEN 9 THEN pg_catalog.chr(92) || 't'
        WHEN 10 THEN pg_catalog.chr(92) || 'n' WHEN 12 THEN pg_catalog.chr(92) || 'f'
        WHEN 13 THEN pg_catalog.chr(92) || 'r'
        ELSE pg_catalog.chr(92) || 'u' || pg_catalog.lpad(pg_catalog.to_hex(codepoint), 4, '0') END;
    END IF;
    IF codepoint = 34 OR codepoint = 92 THEN RETURN pg_catalog.chr(92) || pg_catalog.chr(codepoint); END IF;
    RETURN pg_catalog.convert_from(memory.jcs_utf8_codepoint(codepoint), 'UTF8');
END $function$;
CREATE FUNCTION memory.jcs_skip_json_whitespace(source bytea, start_position integer) RETURNS integer LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path = '' AS $function$
DECLARE current integer := start_position;
BEGIN
    WHILE current < pg_catalog.octet_length(source)
        AND pg_catalog.get_byte(source, current) IN (9, 10, 13, 32) LOOP current := current + 1; END LOOP;
    RETURN current;
END $function$;
CREATE FUNCTION memory.jcs_parse_json_string(source bytea, start_position integer, for_key boolean) RETURNS memory.jcs_string_result LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path = '' AS $function$
DECLARE result memory.jcs_string_result; decoded_parts text[] := ARRAY[]::text[];
    sort_parts text[] := ARRAY[]::text[]; canonical_parts text[] := ARRAY[]::text[];
    part_count integer := 0; part_capacity integer := 0;
    current integer := start_position + 1; chunk_start integer := start_position + 1;
    current_byte integer; escape_byte integer; codepoint integer; high_surrogate integer;
    low_surrogate integer; hex_token text; raw bytea; raw_text text;
BEGIN
    IF start_position >= pg_catalog.octet_length(source)
        OR pg_catalog.get_byte(source, start_position) <> 34 THEN
        RAISE EXCEPTION 'expected a JSON string' USING ERRCODE = '22023';
    END IF;
    WHILE current < pg_catalog.octet_length(source) LOOP
        current_byte := pg_catalog.get_byte(source, current);
        IF current_byte = 34 OR current_byte = 92 THEN
            IF current > chunk_start THEN
                raw := pg_catalog.substr(source, chunk_start + 1, current - chunk_start);
                raw_text := pg_catalog.convert_from(raw, 'UTF8');
                IF part_count >= part_capacity THEN
                    part_capacity := GREATEST(8, part_capacity * 2); decoded_parts := decoded_parts || pg_catalog.array_fill(''::text, ARRAY[part_capacity - part_count]); canonical_parts := canonical_parts || pg_catalog.array_fill(''::text, ARRAY[part_capacity - part_count]);
                    IF for_key THEN sort_parts := sort_parts || pg_catalog.array_fill(''::text, ARRAY[part_capacity - part_count]); END IF;
                END IF;
                part_count := part_count + 1; decoded_parts[part_count] := pg_catalog.encode(raw, 'hex');
                canonical_parts[part_count] := raw_text;
                IF for_key THEN sort_parts[part_count] := pg_catalog.encode(memory.jcs_utf16be(raw_text), 'hex'); END IF;
            END IF;
        END IF;
        IF current_byte = 34 THEN
            result.decoded := pg_catalog.decode(pg_catalog.array_to_string(decoded_parts[1:part_count], ''), 'hex');
            IF for_key THEN
                result.sort_key := pg_catalog.decode(pg_catalog.array_to_string(sort_parts[1:part_count], ''), 'hex');
            END IF;
            result.canonical := '"' || pg_catalog.array_to_string(canonical_parts[1:part_count], '') || '"';
            result.next_position := current + 1;
            RETURN result;
        ELSIF current_byte < 32 THEN
            RAISE EXCEPTION 'unescaped control character in JSON string' USING ERRCODE = '22023';
        ELSIF current_byte = 92 THEN
            IF current + 1 >= pg_catalog.octet_length(source) THEN
                RAISE EXCEPTION 'unterminated JSON escape' USING ERRCODE = '22023';
            END IF;
            escape_byte := pg_catalog.get_byte(source, current + 1);
            IF escape_byte IN (34, 47, 92, 98, 102, 110, 114, 116) THEN
                codepoint := CASE escape_byte WHEN 34 THEN 34 WHEN 47 THEN 47 WHEN 92 THEN 92
                    WHEN 98 THEN 8 WHEN 102 THEN 12 WHEN 110 THEN 10 WHEN 114 THEN 13 WHEN 116 THEN 9 END;
                IF part_count >= part_capacity THEN
                    part_capacity := GREATEST(8, part_capacity * 2); decoded_parts := decoded_parts || pg_catalog.array_fill(''::text, ARRAY[part_capacity - part_count]); canonical_parts := canonical_parts || pg_catalog.array_fill(''::text, ARRAY[part_capacity - part_count]);
                    IF for_key THEN sort_parts := sort_parts || pg_catalog.array_fill(''::text, ARRAY[part_capacity - part_count]); END IF;
                END IF;
                part_count := part_count + 1; decoded_parts[part_count] := pg_catalog.lpad(pg_catalog.to_hex(codepoint), 2, '0');
                IF for_key THEN sort_parts[part_count] := pg_catalog.lpad(pg_catalog.to_hex(codepoint), 4, '0'); END IF;
                canonical_parts[part_count] := CASE escape_byte
                    WHEN 34 THEN pg_catalog.chr(92) || pg_catalog.chr(34) WHEN 47 THEN pg_catalog.chr(47)
                    WHEN 92 THEN pg_catalog.chr(92) || pg_catalog.chr(92)
                    WHEN 98 THEN pg_catalog.chr(92) || 'b' WHEN 102 THEN pg_catalog.chr(92) || 'f'
                    WHEN 110 THEN pg_catalog.chr(92) || 'n' WHEN 114 THEN pg_catalog.chr(92) || 'r'
                    WHEN 116 THEN pg_catalog.chr(92) || 't' END;
                current := current + 2; chunk_start := current; CONTINUE;
            ELSIF escape_byte <> 117 THEN
                RAISE EXCEPTION 'invalid JSON escape' USING ERRCODE = '22023';
            END IF;
            IF current + 5 >= pg_catalog.octet_length(source) THEN
                RAISE EXCEPTION 'truncated Unicode escape' USING ERRCODE = '22023';
            END IF;
            IF GREATEST(pg_catalog.get_byte(source, current + 2), pg_catalog.get_byte(source, current + 3),
                pg_catalog.get_byte(source, current + 4), pg_catalog.get_byte(source, current + 5)) >= 128 THEN
                RAISE EXCEPTION 'invalid Unicode escape' USING ERRCODE = '22023';
            END IF;
            hex_token := pg_catalog.convert_from(pg_catalog.substr(source, current + 3, 4), 'UTF8');
            IF hex_token COLLATE "C" !~ '^[0-9A-Fa-f]{4}$' THEN
                RAISE EXCEPTION 'invalid Unicode escape' USING ERRCODE = '22023';
            END IF;
            codepoint := ('x' || hex_token)::bit(16)::integer; high_surrogate := NULL;
            IF codepoint BETWEEN 55296 AND 56319 THEN
                IF current + 11 >= pg_catalog.octet_length(source)
                    OR pg_catalog.get_byte(source, current + 6) <> 92
                    OR pg_catalog.get_byte(source, current + 7) <> 117 THEN
                    RAISE EXCEPTION 'lone high surrogate' USING ERRCODE = '22023';
                END IF;
                IF GREATEST(pg_catalog.get_byte(source, current + 8), pg_catalog.get_byte(source, current + 9),
                    pg_catalog.get_byte(source, current + 10), pg_catalog.get_byte(source, current + 11)) >= 128 THEN
                    RAISE EXCEPTION 'invalid low surrogate' USING ERRCODE = '22023';
                END IF;
                hex_token := pg_catalog.convert_from(pg_catalog.substr(source, current + 9, 4), 'UTF8');
                IF hex_token COLLATE "C" !~ '^[0-9A-Fa-f]{4}$' THEN
                    RAISE EXCEPTION 'invalid low surrogate' USING ERRCODE = '22023';
                END IF;
                low_surrogate := ('x' || hex_token)::bit(16)::integer;
                IF low_surrogate NOT BETWEEN 56320 AND 57343 THEN
                    RAISE EXCEPTION 'invalid low surrogate' USING ERRCODE = '22023';
                END IF;
                high_surrogate := codepoint;
                codepoint := 65536 + ((codepoint - 55296) << 10) + (low_surrogate - 56320);
                current := current + 12;
            ELSIF codepoint BETWEEN 56320 AND 57343 THEN
                RAISE EXCEPTION 'lone low surrogate' USING ERRCODE = '22023';
            ELSE current := current + 6; END IF;
            IF part_count >= part_capacity THEN
                part_capacity := GREATEST(8, part_capacity * 2); decoded_parts := decoded_parts || pg_catalog.array_fill(''::text, ARRAY[part_capacity - part_count]); canonical_parts := canonical_parts || pg_catalog.array_fill(''::text, ARRAY[part_capacity - part_count]);
                IF for_key THEN sort_parts := sort_parts || pg_catalog.array_fill(''::text, ARRAY[part_capacity - part_count]); END IF;
            END IF;
            part_count := part_count + 1; decoded_parts[part_count] := pg_catalog.encode(memory.jcs_utf8_codepoint(codepoint), 'hex');
            canonical_parts[part_count] := memory.jcs_canonical_codepoint(codepoint);
            IF for_key THEN
                sort_parts[part_count] := CASE WHEN high_surrogate IS NOT NULL THEN
                    pg_catalog.lpad(pg_catalog.to_hex(high_surrogate), 4, '0') || pg_catalog.lpad(pg_catalog.to_hex(low_surrogate), 4, '0')
                    ELSE pg_catalog.lpad(pg_catalog.to_hex(codepoint), 4, '0') END;
            END IF;
            chunk_start := current; CONTINUE;
        END IF;
        current := current + 1;
    END LOOP;
    RAISE EXCEPTION 'unterminated JSON string' USING ERRCODE = '22023';
END $function$;
CREATE FUNCTION memory.jcs_parse_json_value(source bytea, start_position integer, depth integer) RETURNS memory.jcs_value_result LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path = '' AS $function$
DECLARE result memory.jcs_value_result; member memory.jcs_value_result; key_result memory.jcs_string_result;
    current integer; token_end integer; current_byte integer; token text; float_value float8;
    parts text[] := ARRAY[]::text[]; sorted_parts text[] := ARRAY[]::text[]; decoded_keys bytea[] := ARRAY[]::bytea[]; sort_keys bytea[] := ARRAY[]::bytea[];
    previous_key bytea; key_index integer; member_count integer := 0; member_capacity integer := 0; sorted_index integer;
BEGIN
    IF depth > 64 THEN RAISE EXCEPTION 'JCS nesting depth exceeds 64' USING ERRCODE = '54000'; END IF;
    current := memory.jcs_skip_json_whitespace(source, start_position);
    IF current >= pg_catalog.octet_length(source) THEN
        RAISE EXCEPTION 'missing JSON value' USING ERRCODE = '22023';
    END IF;
    current_byte := pg_catalog.get_byte(source, current);
    IF current_byte = 34 THEN
        key_result := memory.jcs_parse_json_string(source, current, false);
        result.kind := 'string'; result.canonical := key_result.canonical;
        result.next_position := key_result.next_position; RETURN result;
    ELSIF current_byte = 116 AND pg_catalog.substr(source, current + 1, 4) = pg_catalog.decode('74727565', 'hex') THEN
        result.kind := 'boolean'; result.canonical := 'true'; result.next_position := current + 4; RETURN result;
    ELSIF current_byte = 102 AND pg_catalog.substr(source, current + 1, 5) = pg_catalog.decode('66616c7365', 'hex') THEN
        result.kind := 'boolean'; result.canonical := 'false'; result.next_position := current + 5; RETURN result;
    ELSIF current_byte = 110 AND pg_catalog.substr(source, current + 1, 4) = pg_catalog.decode('6e756c6c', 'hex') THEN
        result.kind := 'null'; result.canonical := 'null'; result.next_position := current + 4; RETURN result;
    ELSIF current_byte = 91 THEN
        current := memory.jcs_skip_json_whitespace(source, current + 1);
        IF current < pg_catalog.octet_length(source) AND pg_catalog.get_byte(source, current) = 93 THEN
            result.kind := 'array'; result.canonical := '[]'; result.next_position := current + 1; RETURN result;
        END IF;
        LOOP
            member := memory.jcs_parse_json_value(source, current, depth + 1);
            IF member_count >= member_capacity THEN
                member_capacity := GREATEST(8, member_capacity * 2); parts := parts || pg_catalog.array_fill(''::text, ARRAY[member_capacity - member_count]);
            END IF;
            member_count := member_count + 1; parts[member_count] := member.canonical;
            current := memory.jcs_skip_json_whitespace(source, member.next_position);
            IF current >= pg_catalog.octet_length(source) THEN
                RAISE EXCEPTION 'unterminated JSON array' USING ERRCODE = '22023';
            END IF;
            current_byte := pg_catalog.get_byte(source, current);
            IF current_byte = 93 THEN
                result.kind := 'array';
                result.canonical := '[' || pg_catalog.array_to_string(parts[1:member_count], ',') || ']';
                result.next_position := current + 1; RETURN result;
            ELSIF current_byte <> 44 THEN
                RAISE EXCEPTION 'expected comma or array terminator' USING ERRCODE = '22023';
            END IF;
            current := current + 1;
        END LOOP;
    ELSIF current_byte = 123 THEN
        current := memory.jcs_skip_json_whitespace(source, current + 1);
        IF current < pg_catalog.octet_length(source) AND pg_catalog.get_byte(source, current) = 125 THEN
            result.kind := 'object'; result.canonical := '{}'; result.next_position := current + 1; RETURN result;
        END IF;
        LOOP
            current := memory.jcs_skip_json_whitespace(source, current);
            key_result := memory.jcs_parse_json_string(source, current, true);
            current := memory.jcs_skip_json_whitespace(source, key_result.next_position);
            IF current >= pg_catalog.octet_length(source) OR pg_catalog.get_byte(source, current) <> 58 THEN
                RAISE EXCEPTION 'expected object colon' USING ERRCODE = '22023';
            END IF;
            member := memory.jcs_parse_json_value(source, current + 1, depth + 1);
            IF member_count >= member_capacity THEN
                member_capacity := GREATEST(8, member_capacity * 2); parts := parts || pg_catalog.array_fill(''::text, ARRAY[member_capacity - member_count]);
                decoded_keys := decoded_keys || pg_catalog.array_fill(''::bytea, ARRAY[member_capacity - member_count]);
                sort_keys := sort_keys || pg_catalog.array_fill(''::bytea, ARRAY[member_capacity - member_count]);
            END IF;
            member_count := member_count + 1; decoded_keys[member_count] := key_result.decoded; sort_keys[member_count] := key_result.sort_key;
            parts[member_count] := key_result.canonical || ':' || member.canonical;
            current := memory.jcs_skip_json_whitespace(source, member.next_position);
            IF current >= pg_catalog.octet_length(source) THEN
                RAISE EXCEPTION 'unterminated JSON object' USING ERRCODE = '22023';
            END IF;
            current_byte := pg_catalog.get_byte(source, current);
            IF current_byte = 125 THEN
                sort_keys := sort_keys[1:member_count];
                sorted_parts := pg_catalog.array_fill(''::text, ARRAY[member_count]);
                sorted_index := 0;
                FOR key_index IN SELECT keys.ordinality::integer FROM unnest(sort_keys)
                    WITH ORDINALITY AS keys(sort_key, ordinality) ORDER BY keys.sort_key LOOP
                    IF decoded_keys[key_index] = previous_key THEN
                        RAISE EXCEPTION 'duplicate object key' USING ERRCODE = '22023';
                    END IF;
                    previous_key := decoded_keys[key_index];
                    sorted_index := sorted_index + 1;
                    sorted_parts[sorted_index] := parts[key_index];
                END LOOP;
                result.kind := 'object';
                result.canonical := '{' || pg_catalog.array_to_string(sorted_parts, ',') || '}';
                result.next_position := current + 1; RETURN result;
            ELSIF current_byte <> 44 THEN
                RAISE EXCEPTION 'expected comma or object terminator' USING ERRCODE = '22023';
            END IF;
            current := current + 1;
        END LOOP;
    END IF;
    token_end := current;
    WHILE token_end < pg_catalog.octet_length(source) LOOP
        current_byte := pg_catalog.get_byte(source, token_end);
        IF NOT (current_byte BETWEEN 48 AND 57 OR current_byte IN (43, 45, 46, 69, 101)) THEN EXIT; END IF;
        token_end := token_end + 1;
    END LOOP;
    token := pg_catalog.convert_from(pg_catalog.substr(source, current + 1, token_end - current), 'UTF8');
    IF token COLLATE "C" !~ '^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$' THEN
        RAISE EXCEPTION 'invalid JSON value or number' USING ERRCODE = '22023';
    END IF;
    IF NOT pg_catalog.pg_input_is_valid(token, 'float8') THEN
        RAISE EXCEPTION 'number is outside the IEEE 754 binary64 domain' USING ERRCODE = '22023';
    END IF;
    float_value := token::float8;
    IF pg_catalog.strpos(token, '.') = 0 AND pg_catalog.strpos(token, 'e') = 0
        AND pg_catalog.strpos(token, 'E') = 0 THEN
        PERFORM memory.jcs_validate_integer(float_value, token);
    END IF;
    result.kind := 'number'; result.canonical := memory.jcs_number_from_float(float_value);
    result.next_position := token_end; RETURN result;
END $function$;
CREATE FUNCTION memory.jcs_parse_json_document(source text) RETURNS memory.jcs_value_result LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path = '' AS $function$
DECLARE source_bytes bytea; result memory.jcs_value_result; final_position integer;
BEGIN
    IF source IS NULL THEN RAISE EXCEPTION 'JSON source must not be null' USING ERRCODE = '22023'; END IF;
    IF pg_catalog.octet_length(source) > 1048576 THEN
        RAISE EXCEPTION 'JSON source exceeds 1 MiB' USING ERRCODE = '54000';
    END IF;
    source_bytes := pg_catalog.convert_to(source, 'UTF8');
    result := memory.jcs_parse_json_value(source_bytes, 0, 0);
    final_position := memory.jcs_skip_json_whitespace(source_bytes, result.next_position);
    IF final_position <> pg_catalog.octet_length(source_bytes) THEN
        RAISE EXCEPTION 'trailing content after JSON value' USING ERRCODE = '22023';
    END IF;
    IF pg_catalog.octet_length(result.canonical) > 1048576 THEN
        RAISE EXCEPTION 'canonical payload exceeds 1 MiB' USING ERRCODE = '54000';
    END IF;
    result.next_position := final_position; RETURN result;
END $function$;
CREATE FUNCTION memory.jcs_canonical(source text) RETURNS bytea LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path = '' AS $function$
DECLARE parsed memory.jcs_value_result;
BEGIN
    parsed := memory.jcs_parse_json_document(source);
    RETURN pg_catalog.convert_to(parsed.canonical, 'UTF8');
END $function$;
REVOKE ALL ON FUNCTION memory.jcs_utf16be(text) FROM PUBLIC, memory_app;
REVOKE ALL ON FUNCTION memory.jcs_format_digits(text, integer, text) FROM PUBLIC, memory_app;
REVOKE ALL ON FUNCTION memory.jcs_validate_integer(double precision, text) FROM PUBLIC, memory_app;
REVOKE ALL ON FUNCTION memory.jcs_number_from_float(double precision) FROM PUBLIC, memory_app;
REVOKE ALL ON FUNCTION memory.jcs_utf8_codepoint(integer) FROM PUBLIC, memory_app;
REVOKE ALL ON FUNCTION memory.jcs_canonical_codepoint(integer) FROM PUBLIC, memory_app;
REVOKE ALL ON FUNCTION memory.jcs_skip_json_whitespace(bytea, integer) FROM PUBLIC, memory_app;
REVOKE ALL ON FUNCTION memory.jcs_parse_json_string(bytea, integer, boolean) FROM PUBLIC, memory_app;
REVOKE ALL ON FUNCTION memory.jcs_parse_json_value(bytea, integer, integer) FROM PUBLIC, memory_app;
REVOKE ALL ON FUNCTION memory.jcs_parse_json_document(text) FROM PUBLIC, memory_app;
REVOKE ALL ON FUNCTION memory.jcs_canonical(text) FROM PUBLIC, memory_app;
