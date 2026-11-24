Feature: MCP extension namespaces are enforced consistently
  Raw and generated protocol validators share the frozen schema.ts namespace rules.

  Scenario: A legal reverse-domain result extension is preserved deeply
    Given a complete CallToolResult with a legal reverse-domain extension
    When both raw and typed validators accept the result
    Then the extension and legal _meta data remain deeply equal

  Scenario Outline: Reserved MCP result namespaces fail closed in raw and typed validation
    Given a complete result with top-level extension "<key>"
    When both raw and typed validators classify the result
    Then both validators reject the reserved extension

    Examples:
      | key                                       |
      | io.modelcontextprotocol/future            |
      | dev.mcp/future                            |
      | org.modelcontextprotocol.api/future       |
      | com.mcp.tools/future                      |

  Scenario Outline: Malformed free-form result extensions fail closed in raw and typed validation
    Given a complete result with top-level extension "<key>"
    When both raw and typed validators classify the result
    Then both validators reject the extension

    Examples:
      | key                         |
      | com.example.vendor/         |
      | com.example.vendor/-name    |
      | example/name                |
      | com..example.vendor/name    |
      | com.example.vendor/a/b      |

  Scenario: Official capability identifiers remain schema-declared extension values
    Given ServerCapabilities with extensions for tasks and OAuth
    When both raw and typed validators accept capabilities
    Then the extensions map and its settings are deeply preserved
    And the outer extensions field is not treated as a free-form extension key

  Scenario: Raw protocol validation has no generated model or Pydantic runtime dependency
    Given the shared namespace and raw protocol modules
    When they are imported in an isolated Python process
    Then neither Pydantic nor a generated MCP model is loaded
