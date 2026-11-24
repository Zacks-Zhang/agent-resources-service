Feature: Frozen MCP schema and generation drift gates
  The 2026-07-28 contract is an offline, reproducible protocol baseline.

  Background:
    Given the frozen MCP protocol version is "2026-07-28"

  Scenario: Official artifacts match their pinned sources and digests
    Given the frozen contract directory "contracts/mcp/2026-07-28"
    When the source manifest is validated with network access disabled
    Then the official core JSON Schema, core schema.ts, and Tasks extension schema are present
    And every artifact records an official source URL and release digest
    And every frozen artifact matches its recorded digest
    And no retrieval URL uses a mutable latest alias

  Scenario: JSON Schema is the generation source and schema.ts is the cross-check
    Given the frozen core JSON Schema and schema.ts come from the same release
    When the generator inputs and TypeScript cross-check are inspected
    Then only the frozen JSON Schema and Tasks schema drive Pydantic generation
    And the schema.ts cross-check covers core types, wire constants, and normative comments

  Scenario: Generated modules identify their frozen source
    Given the checked-in generated Pydantic v2 modules
    When their provenance headers are compared with the source manifest
    Then every generated module has a generated-file do-not-edit marker
    And every generated module records the digest of its frozen source

  Scenario: Clean regeneration and check mode produce zero drift
    Given a clean checkout with no uncommitted generated files
    When the MCP types are regenerated from the frozen schemas
    And the command "uv run python scripts/generate_mcp_types.py --check" runs
    Then regeneration exits with code 0
    And check mode exits with code 0
    And regenerated files are byte-for-byte identical to the checked-in files
    And the generated file diff is empty

  Scenario: Check mode rejects a manual generated-file edit
    Given a generated MCP module differs from its reproducible output
    When the command "uv run python scripts/generate_mcp_types.py --check" runs
    Then check mode exits with a non-zero code
    And the drift report names the manually changed module

  Scenario: Identical JSON Schema semantics pass the semantic diff
    Given an exact copy of the frozen core JSON Schema
    When the semantic diff compares it with the frozen baseline
    Then the semantic diff exits with code 0
    And no required, union, enum, or additionalProperties drift is reported

  Scenario Outline: Semantic drift rejects a <drift_kind> change
    Given a copy of the frozen core JSON Schema
    When the semantic mutation "<mutation>" is applied
    And the semantic diff compares it with the frozen baseline
    Then the semantic diff exits with a non-zero code
    And the drift report identifies "<drift_kind>" and "<json_location>"

    Examples:
      | drift_kind          | mutation                                  | json_location                  |
      | required            | remove name from Tool required            | $defs.Tool.required            |
      | union               | remove one alternative from ContentBlock  | $defs.ContentBlock.anyOf       |
      | enum                | remove user from Role enum                | $defs.Role.enum                |
      | additionalProperties | change Tool additionalProperties         | $defs.Tool.additionalProperties |
