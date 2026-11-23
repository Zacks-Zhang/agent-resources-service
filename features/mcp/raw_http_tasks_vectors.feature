Feature: Raw MCP HTTP and Tasks golden vectors
  Modern Streamable HTTP uses one POST endpoint and per-request capability negotiation.

  Background:
    Given raw MCP golden vectors under "tests/contract/mcp/vectors"
    And the raw vector harness has no generated MCP model imports
    And network access is disabled

  Scenario Outline: A single POST supports a <response_kind> response
    Given a valid raw server/discover HTTP request with response media type "<media_type>"
    When the HTTP binding is checked against the raw modern transport contract
    Then the request uses POST on the single MCP endpoint
    And the MCP-Protocol-Version header equals the body protocolVersion
    And the Mcp-Method header equals "server/discover"
    And the response media type is "<media_type>"
    And no initialize, protocol session, GET stream, or Last-Event-ID is required

    Examples:
      | response_kind | media_type        |
      | JSON          | application/json  |
      | request SSE   | text/event-stream |

  Scenario: Legacy GET streaming and event resumption are not modern transport
    Given raw HTTP vectors for a GET stream and Last-Event-ID resumption
    When they are checked against the raw modern transport contract
    Then neither vector is a valid modern MCP transport exchange
    And no modern session or resumption state is inferred

  Scenario Outline: Protocol version binding failures are explicit
    Given a raw modern request with header version "<header_version>" and body version "<body_version>"
    When the HTTP version binding is checked
    Then the HTTP status is 400
    And the JSON-RPC error code is <error_code>
    And the error identity is "<error_identity>"

    Examples:
      | header_version | body_version | error_code | error_identity                  |
      | <absent>       | 2026-07-28   | -32020     | HeaderMismatch                  |
      | not-a-date     | not-a-date   | -32020     | HeaderMismatch                  |
      | 2026-07-28     | <absent>     | -32602     | InvalidParams                   |
      | 2025-11-25     | 2026-07-28   | -32020     | HeaderMismatch                  |
      | 2099-01-01     | 2099-01-01   | -32022     | UnsupportedProtocolVersionError |

  Scenario: An unsupported version error lists supported versions
    Given a raw request whose header and body both select "2099-01-01"
    When the HTTP version binding is checked
    Then the error data contains supported
    And supported contains "2026-07-28"

  Scenario Outline: Required HTTP routing headers fail closed
    Given a valid raw HTTP request for method "<method>" with body name "search"
    When its "<header_name>" header is set to "<header_value>"
    And the HTTP routing headers are checked
    Then the HTTP status is 400
    And the JSON-RPC error code is -32020

    Examples:
      | method     | header_name         | header_value   |
      | tools/call | Mcp-Method           | <absent>       |
      | tools/call | Mcp-Method           | prompts/get    |
      | tools/call | Mcp-Name             | <absent>       |
      | tools/call | Mcp-Name             | other          |

  Scenario: HTTP header names are case-insensitive
    Given a valid raw tools/call request whose body name is "search"
    And its lowercase "mcp-name" header is "search"
    When the HTTP routing headers are checked
    Then the header binding is valid

  Scenario Outline: Base64 sentinel encodes values that cannot be literal headers
    Given a raw tools/call request whose body name is the JSON string '<body_name>'
    And its Mcp-Name header is "<header_value>"
    When the HTTP routing headers are checked
    Then the header binding is valid
    And the decoded header name is deeply equal to the body name

    Examples:
      | body_name                  | header_value                                                    |
      | "search"                   | search                                                          |
      | "搜索🔍"                   | =?base64?5pCc57Si8J+UjQ==?=                                     |
      | " search "                 | =?base64?IHNlYXJjaCA=?=                                         |
      | "line\nbreak"              | =?base64?bGluZQpicmVhaw==?=                                     |
      | "=?base64?c2VhcmNo?="      | =?base64?PT9iYXNlNjQ/YzJWaGNtTm8/PQ==?=                       |

  Scenario Outline: Malformed or mismatched Base64 headers are rejected
    Given a raw tools/call request whose body name is the JSON string '<body_name>'
    And its Mcp-Name header is "<header_value>"
    When the HTTP routing headers are checked
    Then the HTTP status is 400
    And the JSON-RPC error code is -32020
    And no decoded name is routed

    Examples:
      | body_name             | header_value                    | failure                 |
      | "搜索🔍"             | 搜索🔍                           | non-ASCII literal       |
      | "search"              | =?base64?%%%?=                  | invalid Base64 alphabet |
      | "search"              | =?base64?c2VhcmNoA?=            | invalid Base64 length   |
      | "search"              | =?BASE64?c2VhcmNo?=             | wrong sentinel case     |
      | "search"              | =?base64?b3RoZXI=?=             | decoded mismatch        |
      | "=?base64?c2VhcmNo?=" | =?base64?c2VhcmNo?=             | ambiguous literal       |

  Scenario Outline: Tasks capability is optional and does not force asynchronous execution
    Given a raw tools/call request whose Tasks extension declaration is "<declaration>"
    And a raw tools/call result with resultType "<result_type>"
    When the raw Tasks capability and result binding are checked
    Then the result classification is "<classification>"

    Examples:
      | declaration | result_type | classification             |
      | declared    | complete    | complete CallToolResult    |
      | declared    | task        | valid CreateTaskResult     |
      | absent      | complete    | complete CallToolResult    |
      | absent      | task        | invalid undeclared task    |

  Scenario: Tasks declarations are not inherited from another request
    Given one raw tools/call request declared the Tasks extension
    And the current raw tools/call request has no Tasks declaration
    And the current response has resultType "task"
    When the raw Tasks capability and result binding are checked
    Then the current response is rejected as an invalid undeclared task

  Scenario: Tasks cannot augment an unsupported method
    Given a raw resources/read request that declares the Tasks extension
    And a raw response with resultType "task"
    When the raw Tasks capability and result binding are checked
    Then the response is rejected because Tasks only augments tools/call in this release

  Scenario: Missing required Tasks capability has a typed error
    Given a raw tools/call request without a Tasks declaration
    And the server cannot complete it without returning a task
    When the raw Tasks capability error is constructed
    Then the JSON-RPC error code is -32021
    And error data requiredCapabilities extensions contains "io.modelcontextprotocol/tasks" with an empty object

  Scenario Outline: Task methods bind their taskId to Mcp-Name
    Given a raw "<method>" request with taskId "task-123" and a Tasks declaration
    And its Mcp-Name header is "<header_value>"
    When the raw Tasks HTTP binding is checked
    Then the binding outcome is "<outcome>"

    Examples:
      | method       | header_value | outcome                       |
      | tasks/get    | task-123     | valid                         |
      | tasks/update | task-123     | valid                         |
      | tasks/cancel | task-123     | valid                         |
      | tasks/get    | <absent>     | HeaderMismatch -32020         |
      | tasks/update | task-other   | HeaderMismatch -32020         |
      | tasks/cancel | task-other   | HeaderMismatch -32020         |

  Scenario Outline: Task methods require a current Tasks declaration
    Given a raw "<method>" request with taskId "task-123" and no Tasks declaration
    When the raw Tasks capability requirement is checked
    Then the JSON-RPC error code is -32021
    And error data requiredCapabilities extensions contains "io.modelcontextprotocol/tasks" with an empty object

    Examples:
      | method       |
      | tasks/get    |
      | tasks/update |
      | tasks/cancel |

  Scenario: A malformed CreateTaskResult fails raw validation
    Given a raw tools/call request that declares the Tasks extension
    And a task result missing the required taskId and ttlMs fields
    When the raw Tasks result is checked
    Then raw validation fails at taskId and ttlMs
    And no task success is returned

  Scenario Outline: A task method result is complete rather than task
    Given a valid raw "<method>" response with resultType "complete"
    When the raw Tasks result is checked
    Then the response is a valid complete result for "<method>"
    And the response is not classified as a CreateTaskResult

    Examples:
      | method       |
      | tasks/get    |
      | tasks/update |
      | tasks/cancel |

  Scenario: Task lifecycle ttlMs is not a response cache TTL
    Given a valid raw tasks/get response with resultType "complete" and task ttlMs 60000
    When the raw Tasks result is checked
    Then its task lifecycle ttlMs is not interpreted as a cache TTL
    And cacheScope is absent
