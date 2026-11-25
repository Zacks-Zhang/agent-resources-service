Feature: Generated Pydantic v2 protocol types
  Core fields are strict while protocol-approved extension data survives round trips.

  Background:
    Given Pydantic v2 models generated from the frozen 2026-07-28 schemas

  Scenario: A valid core Tool is accepted without coercion
    Given the following Tool JSON
      """
      {
        "name": "search",
        "inputSchema": {
          "type": "object",
          "properties": {"query": {"type": "string"}},
          "required": ["query"],
          "additionalProperties": false
        }
      }
      """
    When the JSON is validated as a generated Tool
    Then validation succeeds
    And the validated name is the string "search"
    And the input schema retains its original JSON constraints

  Scenario Outline: Invalid core Tool data is rejected
    Given a valid Tool JSON document
    When the core mutation "<mutation>" is applied
    And the JSON is validated as a generated Tool
    Then validation fails at "<error_location>"
    And no default or scalar coercion makes the document valid

    Examples:
      | mutation                         | error_location |
      | remove the required name         | name           |
      | set name to the number 7         | name           |
      | set inputSchema to an empty list | inputSchema    |
      | add the core field vendorNote    | vendorNote     |

  Scenario: Arbitrary _meta JSON values are preserved
    Given a valid Tool JSON document with the following _meta value
      """
      {
        "com.example.vendor/trace": {
          "nullValue": null,
          "falseValue": false,
          "integerValue": 7,
          "decimalValue": 1.25,
          "mixedArray": [1, "two", null, {"nested": true}]
        }
      }
      """
    When the Tool is validated and serialized back to JSON-compatible data
    Then the _meta key "com.example.vendor/trace" is deeply equal to its original JSON value

  Scenario: A reverse-domain result extension is preserved
    Given a complete CallToolResult JSON document with content and the following extension
      """
      {
        "com.example.vendor/diagnostic": {
          "attempts": 2,
          "tags": ["primary", "fallback"],
          "detail": {"cacheHit": false, "reason": null}
        }
      }
      """
    When the result is validated and serialized back to JSON-compatible data
    Then the extension key "com.example.vendor/diagnostic" is deeply equal to its original JSON value
    And all complete result core fields remain present

  Scenario: An unknown core resultType cannot be classified as success
    Given a JSON-RPC response whose result has resultType "future_success"
    When the response is classified with the generated result variants
    Then result classification fails with an unknown resultType error
    And the response is not returned as complete, input_required, or task success

  Scenario: An unknown core content discriminator is rejected
    Given the following content block JSON
      """
      {"type": "future_content", "text": "must not become TextContent"}
      """
    When the JSON is validated as a generated ContentBlock
    Then validation fails with an unknown content type error
    And the content block is not coerced to TextContent

  Scenario: A tool execution error remains a complete result
    Given a CallToolResult JSON document with resultType "complete" and isError true
    When the result is validated and classified
    Then classification returns a complete CallToolResult
    And isError remains true
    And no JSON-RPC protocol error is synthesized
