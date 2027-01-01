Feature: Application memory wiring over real identity facts
  Scenario: Complete settings expose memory capabilities, spaces and items through the real app
    Given a PostgreSQL server with identity, memory and mcp migration targets
    When the application starts with complete settings
    Then the memory capabilities endpoint reports the builtin provider contract
    And caller A creates a space with an item and reads both back through the real app
  Scenario: Callers stay isolated in the wired memory application
    Given a PostgreSQL server with identity, memory and mcp migration targets
    When the application starts with complete settings
    And caller A creates a space with an item and an export task
    Then caller B cannot read caller A's space, item or task
  Scenario: Forget tasks authorize through the real identity fence
    Given a PostgreSQL server with identity, memory and mcp migration targets
    When the application starts with complete settings
    And the caller identity is seeded with memory scopes
    And caller A forgets a space with items
    Then the forget task succeeds and leaves items tombstoned without export artifacts
  Scenario: Forget tasks fail closed when the identity fence rejects authorization
    Given a PostgreSQL server with identity, memory and mcp migration targets
    When the application starts with complete settings
    And the caller identity is seeded without memory scopes
    And caller A forgets a space with items
    Then the forget task fails with task authorization denied
  Scenario: Actor assertions verify against real identity facts and fail closed
    Given a PostgreSQL server with identity, memory and mcp migration targets
    When the application starts with complete settings
    And the caller actor identity is seeded with a real assertion
    Then caller A reads memory capabilities with a valid actor assertion
    When caller A sends memory capabilities with a tampered actor assertion
    Then the request is rejected as authentication required without leaking secrets
