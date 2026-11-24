Feature: Raw MCP JSON golden vectors
  Raw protocol correctness is checked without generated Pydantic models or runtime network access.

  Background:
    Given raw MCP golden vectors under "tests/contract/mcp/vectors"
    And the raw vector harness has no generated MCP model imports
    And network access is disabled

  Scenario: A direct discover request carries per-request version and capabilities
    Given the following raw JSON request
      """
      {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "server/discover",
        "params": {
          "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}
          }
        }
      }
      """
    When the request is checked against the raw modern protocol contract
    Then the request is valid without any prior initialize request
    And the client capabilities are read from this request only

  Scenario: A discover result advertises server capabilities and preserves extensions
    Given the following raw JSON result
      """
      {
        "resultType": "complete",
        "ttlMs": 0,
        "cacheScope": "private",
        "supportedVersions": ["2026-07-28"],
        "capabilities": {
          "tools": {},
          "extensions": {"io.modelcontextprotocol/tasks": {}}
        },
        "_meta": {
          "com.example.vendor/discovery": {"region": "test", "degraded": false}
        },
        "com.example.vendor/resultExtension": {"values": [1, null, true]}
      }
      """
    When the result is checked against the raw DiscoverResult contract
    Then the result is a valid complete DiscoverResult
    And the server capabilities are read only from capabilities
    And both reverse-domain extension values are deeply equal to their original JSON

  Scenario: initialize is not a modern negotiation method
    Given a raw request with method "initialize" and protocol version "2026-07-28"
    When the request is checked against the raw modern protocol contract
    Then the request is rejected as an unknown modern method
    And no initialize capability or session state is created

  Scenario: An input_required result is distinct from a final result
    Given the following raw JSON result
      """
      {
        "resultType": "input_required",
        "requestState": "opaque-state",
        "com.example.vendor/inputMetadata": {"retryable": true}
      }
      """
    When the result is checked against the raw InputRequiredResult contract
    Then the result is classified as input_required
    And it is not classified as complete
    And cache fields ttlMs and cacheScope are absent
    And the reverse-domain extension is preserved

  Scenario Outline: Malformed raw JSON protocol input fails closed
    Given the raw JSON golden vector "<vector_name>"
    When the vector is checked against the raw modern protocol contract
    Then raw validation fails with "<expected_failure>"
    And no successful protocol result is produced

    Examples:
      | vector_name                       | expected_failure             |
      | malformed_json_syntax             | JSON parse error -32700      |
      | unsupported_jsonrpc_version       | invalid JSON-RPC request     |
      | missing_protocol_version_meta     | required protocolVersion     |
      | missing_client_capabilities_meta  | required clientCapabilities  |
      | missing_result_type               | required resultType          |
      | unknown_core_result_type          | unknown resultType           |
      | unknown_core_content_type         | unknown content type         |
      | unprefixed_core_extension_field   | unknown core field           |
